"""主控调度：拉取告警 → 频次降噪 → 事件落库 → 分诊 → 并发分析 → 状态回写。

架构借鉴 Super-agent 的 Router / Worker / Watchdog 分层：

  Router    只做分诊和记账。决定一条事件该走哪个分析器，把任务写进状态库，
            并在**单线程**里完成所有数据库写入，避免并发写冲突。
  Worker    是纯函数：给定一个 job，产出报告文件和一份结构化回执，
            **不写状态库**。因此可以放心并发，也可以随时被杀掉重来。
  Watchdog  回收「持有租约但已经超时」的任务：未超重试次数的重新排队，
            超限的转人工（needs_human），而不是无声无息地丢掉。

这套分层解决的是上一版的三个实际问题：
  1. 单条慢查询会把整批卡住——Worker 并发后按最慢的算；
  2. 进程中途被杀，正在跑的那条永远停在「未处理」——租约过期由 Watchdog 捞回来；
  3. 失败只有一行日志，没有状态、没有重试——现在有 attempts / last_error / needs_human。
"""

from __future__ import annotations

import argparse
import concurrent.futures as futures
from contextlib import contextmanager
from contextvars import copy_context
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import threading
import time
import uuid
from collections import Counter, defaultdict
from copy import deepcopy
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterable

import config
import alert_aggregation as aggregation
import evidence_snapshot
import report_supplements
import graph
from nat_forward import ForwardNatSearch
import utils
import attack_chain
from analyze_inbound import analyze_inbound
from analyze_outbound import analyze_outbound
import claim_audit
from utils import ch_soft, fmt, parse_ts

# 任务状态机
PENDING = "pending"
RUNNING = "running"
DONE = "done"
NEEDS_HUMAN = "needs_human"

SCHEMA = """
CREATE TABLE IF NOT EXISTS daily_events (
    fingerprint     TEXT PRIMARY KEY,
    alert_date      TEXT NOT NULL,
    src_ip          TEXT,
    src_port        INTEGER,
    dst_ip          TEXT,
    dst_port        INTEGER,
    protocol        TEXT,
    attack_name     TEXT,
    severity        TEXT,
    action          TEXT,
    application     TEXT,
    http_host       TEXT,
    direction       TEXT,
    first_seen      TEXT,
    last_seen       TEXT,
    event_count     INTEGER,
    src_port_count  INTEGER,
    risk_score      INTEGER DEFAULT 0,
    risk_reasons    TEXT,
    category        TEXT,
    attck_tactic    TEXT,
    attck_technique TEXT,
    chain_id        TEXT,
    chain_archetype TEXT,
    chain_bonus     INTEGER DEFAULT 0,
    state           TEXT DEFAULT 'pending',
    lease_until     TEXT,
    worker          TEXT,
    attempts        INTEGER DEFAULT 0,
    last_error      TEXT,
    is_processed    INTEGER DEFAULT 0,
    processed_at    TEXT,
    analysis_kind   TEXT,
    report_path     TEXT,
    note            TEXT,
    claim_resets    INTEGER DEFAULT 0,
    created_at      TEXT,
    tracked         INTEGER NOT NULL DEFAULT 0,
    covered_count   INTEGER NOT NULL DEFAULT 0,
    identity_mode   TEXT NOT NULL DEFAULT '',
    identity_scope  TEXT NOT NULL DEFAULT '',
    identity_port   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS high_value_history (
    fingerprint   TEXT PRIMARY KEY,
    subject       TEXT,
    reason        TEXT,
    score         INTEGER,
    report_path   TEXT,
    created_at    TEXT
);

CREATE TABLE IF NOT EXISTS handoffs (
    fingerprint   TEXT PRIMARY KEY,
    alert_date    TEXT,
    subject       TEXT,
    reason        TEXT,
    score         INTEGER,
    report_path   TEXT,
    created_at    TEXT,
    resolved      INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS run_metrics (
    run_id   TEXT,
    ts       TEXT,
    stage    TEXT,
    metric   TEXT,
    value    REAL,
    note     TEXT
);

-- 一个账号在一个自然日内只出一份报告（第一份走全流程，其余只做轻量归属）。
-- ports/ips 存 JSON：{"222.195.81.73": [53772, 6047, ...]}，用于后续事件快速判断
-- "这条告警是不是已经并进过报告的那个人"，以及结算阶段按端口认领。
CREATE TABLE IF NOT EXISTS account_reports (
    account     TEXT NOT NULL,
    alert_date  TEXT NOT NULL,
    report_path TEXT NOT NULL,
    t0          TEXT,
    t1          TEXT,
    ips         TEXT,
    ports       TEXT,
    events      INTEGER DEFAULT 1,
    merged      INTEGER DEFAULT 0,
    created_at  TEXT,
    updated_at  TEXT,
    PRIMARY KEY (account, alert_date)
);
""" + aggregation.SCHEMA


# --------------------------------------------------------------------------
# 状态库
# --------------------------------------------------------------------------
def _migrate(conn: sqlite3.Connection) -> None:
    """兼容上一版只带 is_processed 的库，补齐租约相关列。"""
    cols = {row[1] for row in conn.execute("PRAGMA table_info(daily_events)")}
    for name, ddl in (
        ("state", "TEXT DEFAULT 'pending'"),
        ("lease_until", "TEXT"),
        ("worker", "TEXT"),
        ("attempts", "INTEGER DEFAULT 0"),
        ("last_error", "TEXT"),
        ("category", "TEXT"),
        ("claim_resets", "INTEGER DEFAULT 0"),
        ("attck_tactic", "TEXT"),
        ("attck_technique", "TEXT"),
        ("chain_id", "TEXT"),
        ("chain_archetype", "TEXT"),
        ("chain_bonus", "INTEGER DEFAULT 0"),
        ("tracked", "INTEGER NOT NULL DEFAULT 0"),
        ("covered_count", "INTEGER NOT NULL DEFAULT 0"),
        ("identity_mode", "TEXT NOT NULL DEFAULT ''"),
        ("identity_scope", "TEXT NOT NULL DEFAULT ''"),
        ("identity_port", "INTEGER NOT NULL DEFAULT 0"),
    ):
        if name not in cols:
            conn.execute(f"ALTER TABLE daily_events ADD COLUMN {name} {ddl}")
    # 老库里没有类别列，补上并按手法名回填——不然这些历史事件永远排在"其他"档里
    if "category" not in cols:
        for row in conn.execute(
            "SELECT fingerprint, attack_name, direction FROM daily_events WHERE category IS NULL"
        ).fetchall():
            conn.execute(
                "UPDATE daily_events SET category = ? WHERE fingerprint = ?",
                (utils.category_of(row[1], row[2]), row[0]),
            )
    conn.execute(
        """UPDATE daily_events SET state =
             CASE WHEN is_processed = 1 THEN 'done' ELSE 'pending' END
           WHERE state IS NULL OR state = ''"""
    )
    conn.execute(
        """UPDATE daily_events SET analysis_kind = NULL, is_processed = 0
           WHERE state = 'pending' AND (analysis_kind IS NOT NULL OR is_processed != 0)"""
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_pending ON daily_events (alert_date, state, risk_score DESC)")
    conn.execute("""CREATE INDEX IF NOT EXISTS idx_outbound_attribution_time ON daily_events (alert_date, last_seen)
                    WHERE direction='OUTBOUND' AND identity_mode IN ('nat','unknown')""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_lease ON daily_events (state, lease_until)")
    conn.commit()


def connect_state(path: str | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(path or config.STATE_DB, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    _migrate(conn)
    return conn


def connect_readonly() -> sqlite3.Connection:
    """Worker 用的只读连接：查得到 peers，但物理上写不进去。"""
    conn = sqlite3.connect(f"file:{Path(config.STATE_DB).as_posix()}?mode=ro", uri=True, timeout=30)
    conn.row_factory = sqlite3.Row
    return conn


def metric(conn: sqlite3.Connection, run_id: str, stage: str, name: str, value: float,
           note: str = "") -> None:
    conn.execute(
        "INSERT INTO run_metrics (run_id, ts, stage, metric, value, note) VALUES (?,?,?,?,?,?)",
        (run_id, fmt(datetime.now()), stage, name, float(value), note),
    )
    conn.commit()


# --------------------------------------------------------------------------
# 取数与降噪
# --------------------------------------------------------------------------
def _benign_filter() -> str:
    return " AND ".join(f"AttackName NOT LIKE '%{k}%'" for k in config.BENIGN_KEYWORDS) or "1"


def frequency_sets(d0: str, d1: str) -> dict[str, Any]:
    """三个频次维度：单源多目标 / 多源单目标 / 同源同目标同端口高频。

    这三个维度必须和取数用同一套剔除规则。以前它们查的是原始表，
    结果爬虫和扫描器把"多源单目标"灌到了 889 个资产（真攻击只有 420 个）——
    一台普通服务器被上百个扫描器扫过，就被当成"被围攻的高危资产"白加 10 分。
    维度是用来描述"真攻击的分布"的，不是描述"互联网有多吵"的。
    """
    where = _benign_filter()
    dim_a = ch_soft(
        f"""
        SELECT toString(SrcIPAddr) FROM logs_db.huawei_ips_logs
        WHERE timestamp BETWEEN '{d0}' AND '{d1}' AND ({where})
        GROUP BY SrcIPAddr
        HAVING uniqExact(DstIPAddr) >= {config.FREQ_SRC_MULTI_DST}
        FORMAT TSV
        """
    )
    dim_b = ch_soft(
        f"""
        SELECT toString(DstIPAddr) FROM logs_db.huawei_ips_logs
        WHERE timestamp BETWEEN '{d0}' AND '{d1}' AND ({where})
        GROUP BY DstIPAddr
        HAVING uniqExact(SrcIPAddr) >= {config.FREQ_DST_MULTI_SRC}
        FORMAT TSV
        """
    )
    dim_c = ch_soft(
        f"""
        SELECT toString(SrcIPAddr), toString(DstIPAddr), DstPort, count() AS c
        FROM logs_db.huawei_ips_logs
        WHERE timestamp BETWEEN '{d0}' AND '{d1}' AND ({where})
        GROUP BY SrcIPAddr, DstIPAddr, DstPort
        HAVING c >= {config.FREQ_SAME_PAIR}
        ORDER BY c DESC
        LIMIT 5000
        FORMAT TSV
        """
    )
    return {
        "src": {r[0] for r in dim_a if r},
        "dst": {r[0] for r in dim_b if r},
        "triple": {(r[0], r[1], r[2]) for r in dim_c if len(r) >= 3},
        "triple_count": {f"{r[0]}|{r[1]}|{r[2]}": int(r[3]) for r in dim_c if len(r) >= 4},
    }


def pull_events(d0: str, d1: str, limit: int = 40000) -> list[dict[str, Any]]:
    alerts = aggregation.fetch_alerts(d0, d1, utils.ch, _benign_filter() or "1", ceiling=min(20000, limit))
    roles = aggregation.load_roles(config.BASE_DIR)
    ips = {a.src_ip for a in alerts if utils.is_campus_public(a.src_ip) and not utils.is_cgnat(a.src_ip)
           and not aggregation.observed_role(roles, a.src_ip, a.time)[0]}
    leases = aggregation.read_leases(ips, d0, d1, utils.maria_soft)
    nat_ranges = aggregation.read_nat_windows(alerts, roles, utils.ch)
    return aggregation.group_alerts(alerts, d0[:10], roles, leases, nat_ranges,
                                    utils.direction_of, utils.category_of)


def _to_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def sort_score(ev: dict[str, Any]) -> int:
    """排队用的分数 = 方向有效权重 + 等级权重 + 攻击链闭环提权 + 风险分 + 类别修正。

    1. 外部到外部（EXTERNAL）最终只会 skip，压到队尾避免挤占每日配额；
    2. 先比 IPS 等级（CRITICAL > HIGH > MEDIUM > LOW）；
    3. 跨阶段失陷闭环（入向利用 + 出向远控/穿透/挖矿）赋予 CHAIN_CLOSURE_PROMOTE 提权，
       确保被厂商标成 MEDIUM 的真实失陷主机不会被上千条已拦截的单点 HIGH 扫描淹没；
    4. 同档内比风险分 + 攻击链加分 + 类别修正（入侵优先、违规外联靠后）。
    """
    if str(ev.get("direction") or "").upper() == "EXTERNAL":
        return -5000 + int(ev.get("risk_score") or 0)
    sev = str(ev.get("severity") or "").upper()
    weight = config.SEVERITY_SORT_WEIGHT.get(sev, 0)
    offset = config.CATEGORY_SORT_OFFSET.get(str(ev.get("category") or "other"), 0)
    c_bonus = int(ev.get("chain_bonus") or 0)
    arch = str(ev.get("chain_archetype") or "")
    promote = config.CHAIN_CLOSURE_PROMOTE if arch in ("compromise_closed_loop", "active_post_exploitation") else 0
    return weight + promote + c_bonus + int(ev.get("risk_score") or 0) + offset


def score_events(events: Iterable[dict[str, Any]], dims: dict[str, set]) -> list[dict[str, Any]]:
    """风险打分 + ATT&CK 战术映射 + 跨阶段攻击链关联提权。"""
    scored = []
    for ev in events:
        score = 0
        reasons: list[str] = []
        category = ev.get("category") or utils.category_of(ev.get("attack_name"), ev.get("direction"))
        label = utils.category_label(category)
        stage = attack_chain.map_attck_event(ev)
        action = (ev["action"] or "").lower()
        blocked = any(action.startswith(a.lower()) for a in config.BLOCKING_ACTIONS)
        if not blocked and str(ev.get("direction") or "").upper() != "EXTERNAL":
            if stage.lethality >= 35 or stage.subkind in ("rat_c2", "webshell", "miner", "exploit_rce"):
                score += 38
                reasons.append("高危载荷未阻断(Permit)")
            elif category == "intrusion":
                score += 18
                reasons.append("入侵流量未阻断(Permit)")
        elif blocked:
            if ev["event_count"] >= 50:
                score += 8
                reasons.append("高频攻击已拦截")
            else:
                score = max(0, score - 8)
                reasons.append("边界已拦截降权")
        if any(k.lower() in (ev["attack_name"] or "").lower() for k in config.WATCHLIST_KEYWORDS):
            # 违规外联的"关注家族"分要低于入侵：它命中关注名单是常态，
            # 给满 40 分会让"用梯子"和"被植入后门"一样重。
            score += 20 if category == "misuse" else 40
            reasons.append(f"命中关注家族({label})")
        if stage.subkind in ("rat_c2", "webshell", "miner"):
            score += 25
            reasons.append(f"ATT&CK高危({stage.tactic_id})")
        if ev["src_ip"] in dims["src"]:
            score += 15
            reasons.append("单源多目标")
        if ev["dst_ip"] in dims["dst"]:
            score += 10
            reasons.append("多源单目标")
        triple = f"{ev['src_ip']}|{ev['dst_ip']}|{ev['dst_port']}"
        if triple in dims["triple_count"]:
            score += 20
            reasons.append(f"同源同目标高频({dims['triple_count'][triple]}次)")
        sev = (ev["severity"] or "").upper()
        if sev == "CRITICAL":
            score += 30
            reasons.append("CRITICAL")
        elif sev == "HIGH":
            score += 20
            reasons.append("HIGH")
        cap = config.CATEGORY_COUNT_CAP.get(category, 25)
        for threshold, bonus in config.EVENT_COUNT_TIERS:
            if ev["event_count"] >= threshold:
                score += min(bonus, cap)
                reasons.append(f"重复{ev['event_count']}次")
                break
        ev["category"] = category
        ev["attck_tactic"] = stage.tactic_id
        ev["attck_technique"] = stage.technique_id
        ev["risk_score"] = score
        ev["risk_reasons"] = ",".join(reasons) or "常规"
        scored.append(ev)

    # 第二遍：在全量事件上做 CGNAT 感知的跨阶段攻击链关联，识别失陷闭环与跳板外攻
    _, chain_map = attack_chain.correlate_events(scored)
    for ev in scored:
        cinfo = chain_map.get(str(ev.get("fingerprint") or ""))
        if cinfo:
            ev["chain_id"] = cinfo.get("chain_id") or ""
            ev["chain_archetype"] = cinfo.get("archetype") or ""
            ev["chain_bonus"] = int(cinfo.get("chain_bonus") or 0)
            if ev["chain_id"] and cinfo.get("archetype_label"):
                ev["risk_reasons"] = f"{cinfo['archetype_label']},{ev['risk_reasons']}"

    scored.sort(key=lambda x: (sort_score(x), x["event_count"]), reverse=True)
    return scored


def _write_event(conn, ev, now, tracked):
    conn.execute("""
        INSERT INTO daily_events(
            fingerprint,alert_date,src_ip,src_port,dst_ip,dst_port,protocol,attack_name,severity,action,
            application,http_host,direction,first_seen,last_seen,event_count,src_port_count,risk_score,
            risk_reasons,category,attck_tactic,attck_technique,chain_id,chain_archetype,chain_bonus,
            state,is_processed,created_at,tracked,identity_mode,identity_scope,identity_port)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'pending',0,?,?,?,?,?)
        ON CONFLICT(fingerprint) DO UPDATE SET
            event_count=excluded.event_count,last_seen=excluded.last_seen,risk_score=excluded.risk_score,
            risk_reasons=excluded.risk_reasons,category=excluded.category,attck_tactic=excluded.attck_tactic,
            attck_technique=excluded.attck_technique,chain_id=excluded.chain_id,
            chain_archetype=excluded.chain_archetype,chain_bonus=excluded.chain_bonus
    """, (ev["fingerprint"],ev["alert_date"],ev["src_ip"],ev["src_port"],ev["dst_ip"],ev["dst_port"],
          ev["protocol"],ev["attack_name"],ev["severity"],ev["action"],ev.get("application",""),
          ev.get("http_host",""),ev["direction"],ev["first_seen"],ev["last_seen"],
          ev["event_count"],ev["src_port_count"],ev.get("risk_score",0),ev.get("risk_reasons",""),
          ev.get("category") or utils.category_of(ev["attack_name"],ev["direction"]),
          ev.get("attck_tactic",""),ev.get("attck_technique",""),ev.get("chain_id",""),
          ev.get("chain_archetype",""),int(ev.get("chain_bonus") or 0),
          now,int(tracked),ev.get("identity_mode",""),ev.get("identity_scope",""),ev.get("identity_port",0)))


def _legacy_members(conn, date, events, now):
    rows = {r["fingerprint"]:r for r in conn.execute(
        "SELECT * FROM daily_events WHERE alert_date=? AND tracked=0",(date,))}
    if not rows:
        return {}
    candidates = defaultdict(list)
    ties = set()
    for group in events:
        for alert in group.get("members") or ():
            matches = [key for key in aggregation.legacy_ids(date,alert) if key in rows]
            if len(matches)>1:
                ties.update(matches)
            for key in matches:
                candidates[key].append(alert)
    for fp,alerts in candidates.items():
        row=rows[fp]
        if row["state"]!=PENDING or fp in ties:
            continue
        if (sum(a.count for a in alerts),min(a.time for a in alerts),max(a.time for a in alerts)) != (
                row["event_count"],row["first_seen"],row["last_seen"]):
            continue
        aggregation.archive(conn,row,"旧待处理组按原始明细重新分组",now)
        conn.execute("DELETE FROM daily_events WHERE fingerprint=?",(fp,))
        del rows[fp]
    return rows


def store_events(conn: sqlite3.Connection, events: list[dict[str, Any]], *,
                 repair: bool = False, commit: bool = True) -> int:
    if not events:
        return 0
    now = fmt(datetime.now())
    if not conn.in_transaction:
        conn.execute("BEGIN IMMEDIATE")
    try:
        by_date=defaultdict(list)
        for event in events:
            by_date[event["alert_date"]].append(event)
        blocked={d:_legacy_members(conn,d,batch,now) for d,batch in by_date.items()} if not repair else {}
        affected=set()
        moved=set()
        for ev in events:
            if "members" not in ev:
                _write_event(conn,ev,now,False)
                affected.add(ev["fingerprint"])
                continue
            old=blocked.get(ev["alert_date"],{})
            selected=[]
            for raw in ev["members"]:
                known=conn.execute("""SELECT a.event_id,a.hits,a.covered,e.state,e.identity_mode
                    FROM event_alerts a JOIN daily_events e ON a.event_id=e.fingerprint
                    WHERE a.alert_key=?""",(raw.key,)).fetchone()
                if known:
                    if known["event_id"]==ev["fingerprint"]:
                        selected.append((raw,known))
                    elif known["state"]==PENDING and not known["covered"] and known["identity_mode"]=="unknown" and ev["identity_mode"]!="unknown":
                        selected.append((raw,known))
                        moved.add(known["event_id"])
                    continue
                if not any(key in old for key in aggregation.legacy_ids(ev["alert_date"],raw)):
                    selected.append((raw,None))
            if not selected:
                continue
            actual=aggregation.apply_members(dict(ev),[raw for raw,_ in selected])
            _write_event(conn,actual,now,True)
            fp=ev["fingerprint"]
            for raw,known in selected:
                if known:
                    conn.execute("UPDATE event_alerts SET event_id=?, hits=max(hits,?) WHERE alert_key=?",
                                 (fp,raw.count,raw.key))
                else:
                    conn.execute("INSERT INTO event_alerts(alert_key,event_id,raw_json,hits) VALUES(?,?,?,?)",
                                 (raw.key,fp,aggregation.pack(raw),raw.count))
            total,covered=aggregation.refresh_group(conn,fp)
            if covered<total:
                conn.execute("""UPDATE daily_events SET state='pending',is_processed=0,
                    processed_at=NULL,attempts=0 WHERE fingerprint=? AND state='done'""",(fp,))
            affected.add(fp)
        for fp in moved:
            total,covered=aggregation.refresh_group(conn,fp)
            if not total:
                conn.execute("DELETE FROM daily_events WHERE fingerprint=? AND state='pending'",(fp,))
            elif total==covered:
                conn.execute("""UPDATE daily_events SET state='done',is_processed=1
                    WHERE fingerprint=? AND state='pending'""",(fp,))
        if commit:
            conn.commit()
        return len(affected)
    except BaseException:
        conn.rollback()
        raise


# --------------------------------------------------------------------------
# Router：分诊与记账
# --------------------------------------------------------------------------
def route(ev: dict[str, Any]) -> str:
    """决定这条事件交给哪个分析器。纯查表，不调用模型，也不查库。"""
    return {
        "INBOUND": "inbound",
        "OUTBOUND": "outbound",
        "INTERNAL": "lateral",
    }.get(ev["direction"], "skip")


def claim(conn: sqlite3.Connection, alert_date: str, limit: int, worker_id: str,
          categories: list[str] | None = None,
          only: list[str] | None = None,
          severities: list[str] | None = None, *,
          require_members: bool = False, reserve: bool = True) -> list[dict[str, Any]]:
    """取走一批任务并打上租约。租约 = 这条任务允许被占用多久。

    排序用「风险分 + 类别修正」：分数相当时入侵优先、违规外联靠后。
    修正量和 config.CATEGORY_SORT_OFFSET 一致，别在这里另写一套数。

    categories 非空时只取这些类别——「先只看违规外联」就是靠它，
    否则入侵类会一直排在前面，违规外联永远轮不上。
    """
    case = " ".join(
        f"WHEN '{cat}' THEN {off}" for cat, off in config.CATEGORY_SORT_OFFSET.items()
    )
    sev_case = " ".join(
        f"WHEN '{sev}' THEN {w}" for sev, w in config.SEVERITY_SORT_WEIGHT.items()
    )
    where = """alert_date = ? AND state = 'pending' AND NOT EXISTS (
        SELECT 1 FROM alert_report_supplements s WHERE s.event_id=daily_events.fingerprint
        AND s.status='waiting')"""
    if require_members:
        where += " AND tracked = 1 AND covered_count < event_count"
    params: list[Any] = [alert_date]
    if categories:
        marks = ",".join("?" for _ in categories)
        where += f" AND coalesce(category, 'other') IN ({marks})"
        params.extend(categories)
    if only:
        # 只跑指定指纹：重跑某批历史报告时用，避免被高分事件挤掉
        marks = ",".join("?" for _ in only)
        where += f" AND fingerprint IN ({marks})"
        params.extend(only)
    if severities:
        # 只跑指定等级：日常先跑 high,critical，MEDIUM 留到夜里或按需回溯
        marks = ",".join("?" for _ in severities)
        where += f" AND upper(coalesce(severity, '')) IN ({marks})"
        params.extend(severities)
    if reserve:
        conn.execute("BEGIN IMMEDIATE")
    rows = conn.execute(
        f"""SELECT *, EXISTS(SELECT 1 FROM alert_report_supplements s
                   WHERE s.event_id=daily_events.fingerprint) AS supplement_released FROM daily_events
           WHERE {where}
           ORDER BY CASE WHEN upper(coalesce(direction, '')) = 'EXTERNAL' THEN -5000 ELSE 0 END
                    + CASE upper(coalesce(severity, '')) {sev_case} ELSE 0 END
                    + CASE WHEN coalesce(chain_archetype, '') IN ('compromise_closed_loop', 'active_post_exploitation')
                           THEN {int(config.CHAIN_CLOSURE_PROMOTE)} ELSE 0 END
                    + coalesce(chain_bonus, 0)
                    + risk_score + CASE coalesce(category, 'other') {case} ELSE 0 END DESC,
                    event_count DESC
           LIMIT ?""",
        (*params, limit),
    ).fetchall()
    if not reserve:
        return [dict(row) for row in rows]
    if not rows:
        conn.commit()
        return []
    lease = fmt(datetime.now() + timedelta(seconds=config.TASK_TIMEOUT))
    conn.executemany(
        """UPDATE daily_events
           SET state = 'running', lease_until = ?, worker = ?, attempts = attempts + 1
           WHERE fingerprint = ? AND state = 'pending'""",
        [(lease, worker_id, r["fingerprint"]) for r in rows],
    )
    conn.commit()
    hits = []
    for row in rows:
        event = dict(row)
        event["worker"] = worker_id
        event["attempts"] = int(event.get("attempts") or 0) + 1
        members = aggregation.pending_members(conn,event["fingerprint"])
        hits.append(aggregation.apply_members(event,members))
    return hits


def _purge_stale(conn: sqlite3.Connection, alert_date: str, events: list[dict[str, Any]]) -> int:
    """取数集合不能作为删除任务的依据。"""
    return 0


def _dedupe_key(ev: dict[str, Any]) -> tuple[str, ...]:
    """批内去重键，必须与结算阶段 mark_related / _mark_covered 的口径一致。

    入向报告的覆盖范围是「这个攻击者对这台资产」，所以按 (源, 目标) 合并；
    出向报告的覆盖范围是「这个出口在 ±6 小时内的全部行为」，所以按源合并。
    并发之后，同一批里被同时 claim 的重复事件来不及靠结算阶段去重，
    必须在这里先塌缩，否则同一个 IP 会被分析好几遍。
    """
    if ev["direction"] == "OUTBOUND":
        # 共享出口（CGNAT / eduroam 出口 / 单位出口）背面是一群互不相干的人，
        # 一个出口 IP 不能只留一条当"代表"——那样 800 条告警会被塌成 1 条，
        # 剩下的人要等下一轮才轮到，而且每轮只前进 16 条。
        # 这类源按「出口 + 端口」区分：同一端口才是同一个人。
        # 独立服务器/固定 IP 仍是「一个源一个报告」。
        # 访客池同理：固定公网 IP 后面是几十台不认证设备，按 IP 合并会把
        # 互不相干的人塌成一条报告。
        if utils.is_shared_nat(ev["src_ip"], ev.get("last_seen")):
            return (ev["src_ip"], str(ev.get("identity_port") or ev["src_port"] or ""))
        return (ev["src_ip"],)
    # 入向按「攻击者 + 被扫描端口」合并：同一个源在同一个端口上打一百台资产，
    # 是同一次扫描战役，一份报告就能覆盖（报告里有扩散目标清单）。
    # 按 (源, 目标) 合并的话，一百个目标就是一百条互不相同的键，一条也塌不掉。
    return (ev["src_ip"], str(ev.get("dst_port") or ""))


def _collapse_batch(conn: sqlite3.Connection, alert_date: str,
                    jobs: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """把同一批里重复的任务合并成一条，其余本轮不再分析。

    合并口径要和结算阶段一致，否则会把别人的告警吃掉：

      * 入向：一份报告覆盖的范围就是「这个攻击者 → 这台资产」，
        所以同一 (源, 目标) 的第 2、3 条确实被这份报告覆盖，可以直接标 related。
      * 出向：合并键只有出口 IP，可一个出口后面挂着几十个不同的 NAT 端口，
        也就是几十个不同的人。此时**不能**直接标已处理——只把租约释放回队列，
        等报告出来后由 _mark_covered 按「端口集合」决定谁真的被覆盖，
        没被覆盖的（别人的端口）继续排队、各自出报告。
    """
    leaders: list[dict[str, Any]] = []
    seen: dict[tuple[str, ...], dict[str, Any]] = {}
    collapsed = 0
    for job in jobs:
        ev = job["event"]
        # 不产生报告的任务（外部到外部 / 地址缺失）不参与合并。
        # 合并进来的同伴要等「某份报告覆盖了它」才能出队，而 skip 永远不出报告：
        # 它们每轮被弹回队列、下轮又排在最前面，队头就此堵死，一条也推进不了。
        if job.get("kind") == "skip":
            leaders.append(job)
            continue
        key = _dedupe_key(ev)
        leader = seen.get(key)
        if leader is None:
            seen[key] = job
            leaders.append(job)
            continue
        # 两个方向都不在这里直接标已处理：报告能不能覆盖它，要看报告里
        # 实际列出的范围（入向是扩散目标清单，出向是端口集合）。
        # 放回队列，等结算阶段的 mark_related 按报告内容确认；没覆盖到的
        # 继续排队、各自出报告，不会被静默吃掉。
        conn.execute(
            """UPDATE daily_events SET state = 'pending', is_processed = 0,
               analysis_kind = NULL, processed_at = NULL, report_path = NULL,
               lease_until = NULL, worker = NULL, note = ?
               WHERE fingerprint = ?""",
            (f"本轮与 {leader['event']['fingerprint'][:12]} 同批，等结算确认覆盖范围",
             ev["fingerprint"]),
        )
        collapsed += 1
    if collapsed:
        conn.commit()
    return leaders, collapsed


def _legacy_rows(conn: sqlite3.Connection) -> str:
    return " AND tracked=0" if any(row[1]=="tracked" for row in conn.execute("PRAGMA table_info(daily_events)")) else ""


def mark_related(conn: sqlite3.Connection, alert_date: str, pairs: list[tuple[str, str]],
                 parent: str, window: tuple[str, str] | None = None,
                 notes: dict[tuple[str, str], str] | None = None) -> int:
    """同一条「攻击者→受害资产」链只分析一次。

    必须带时间边界：报告的查询窗口是 ±6 小时，同一个攻击者对同一台资产可能上午打过、
    晚上又打。只按 (源, 目标) 标会把晚上那批也标成已处理，而报告根本没查过那段时间。
    窗口传不进来时宁可不标，让它们各自排队，也不要静默吃掉。

    notes 可给某一对指定说明（比如"扩散合并"），让状态库里能区分
    "同一条链重复" 和 "被别的报告顺带合并"，审计时才看得出区别。
    """
    if not window:
        return 0
    legacy = _legacy_rows(conn)
    marked = 0
    for src_ip, dst_ip in {(s, d) for s, d in pairs if s and d}:
        note = (notes or {}).get((src_ip, dst_ip)) or f"由 {parent[:12]} 关联"
        cur = conn.execute(
            f"""UPDATE daily_events SET state = 'done', is_processed = 1, processed_at = ?,
               analysis_kind = 'related', lease_until = NULL, note = ?
               WHERE alert_date = ? AND state IN ('pending','running')
                 AND src_ip = ? AND dst_ip = ?
                 AND last_seen BETWEEN ? AND ?{legacy}""",
            (fmt(datetime.now()), note, alert_date, src_ip, dst_ip,
             window[0], window[1]),
        )
        marked += cur.rowcount
    conn.commit()
    return marked


def _mark_by_src(conn: sqlite3.Connection, alert_date: str, src_ip: str, parent: str) -> int:
    cur = conn.execute(
        f"""UPDATE daily_events SET state = 'done', is_processed = 1, processed_at = ?,
           analysis_kind = 'related', lease_until = NULL, note = ?
           WHERE alert_date = ? AND state IN ('pending','running') AND src_ip = ?{_legacy_rows(conn)}""",
        (fmt(datetime.now()), f"由 {parent[:12]} 关联（同源服务器）", alert_date, src_ip),
    )
    conn.commit()
    return cur.rowcount


def _mark_covered(conn: sqlite3.Connection, alert_date: str, covered: dict[str, Any],
                  parent: str, append_to: str | None = None) -> int:
    """出向报告的窗口覆盖标记。

    出向事件的 src_ip 是**校园公网出口**，一个出口后面挂着几十到几百个 NAT 端口，
    也就是几十到几百个不同的人。只按 src_ip 标，等于把别人在这段时间的告警一起吃掉。
    所以必须收敛到 (公网IP, NAT端口)——端口集合来自该账号自己的 NAT 还原结果。

    端口多到不能塞进 IN 子句（一次可能几千个），改成先查候选、在 Python 里按端口筛，
    再按指纹分批更新。宁可少标（漏掉的会被重新排队、多分析一次），不要多标。

    append_to：把顺带标掉的这几条也写进报告的「同账号并入的告警」。
    合并型收据的认领范围只有 ±5 分钟、一个端口，命中通常 0~2 条；不写进报告的话，
    这几条在审计里就是"标了但没有任何报告提到它"。
    """
    legacy = _legacy_rows(conn)
    ports_by_ip: dict[str, set[int]] = {}
    for ip, ports in (covered.get("ports") or {}).items():
        if ip:
            ports_by_ip[str(ip)] = {_to_int(p) for p in ports if _to_int(p) >= 0}

    # 固定 IP 用户：账号就是 IP，覆盖范围是整个 IP 在窗口内的行为，
    # 不再按端口筛（它本来就没有 NAT 端口）。
    if covered.get("whole_ip") and covered.get("src_ip"):
        ip = str(covered["src_ip"])
        cur = conn.execute(
            f"""UPDATE daily_events SET state = 'done', is_processed = 1, processed_at = ?,
               analysis_kind = 'related', lease_until = NULL, note = ?
               WHERE alert_date = ? AND state IN ('pending','running')
                 AND src_ip = ? AND last_seen BETWEEN ? AND ?{legacy}""",
            (fmt(datetime.now()), f"由 {parent[:12]} 的分析窗口覆盖（固定 IP）",
             alert_date, ip, covered["t0"], covered["t1"]),
        )
        conn.commit()
        return cur.rowcount

    if not ports_by_ip:
        # 直连但非独占的地址（轮转地址）：按本人在这台地址上的在线时段认领。
        # 不认领的话，同账号的事件会因为"没有任何报告覆盖它"被反复重新分析，
        # 形成「退回 → 认领 → 再退回」的空转；按整 IP 认领又会把别人的告警吃掉。
        spans = covered.get("spans") or []
        spans_ip = covered.get("spans_ip") or covered.get("src_ip")
        if spans and spans_ip:
            now = fmt(datetime.now())
            note = f"由 {parent[:12]} 的分析窗口覆盖（直连地址·本人在线时段）"
            marked = 0
            for start, end in spans:
                cur = conn.execute(
                    f"""UPDATE daily_events SET state = 'done', is_processed = 1, processed_at = ?,
                       analysis_kind = 'related', lease_until = NULL, note = ?
                       WHERE alert_date = ? AND state IN ('pending','running')
                         AND src_ip = ? AND last_seen BETWEEN ? AND ?{legacy}""",
                    (now, note, alert_date, str(spans_ip), start, end),
                )
                marked += max(cur.rowcount, 0)
            conn.commit()
            return marked
        return 0

    now = fmt(datetime.now())
    note = f"由 {parent[:12]} 的分析窗口覆盖"
    marked = 0
    lives = covered.get("lives") or []
    account = str(covered.get("account") or "")
    slack = int(config.NAT_MATCH_TOLERANCE)
    for ip, ports in ports_by_ip.items():
        rows = conn.execute(
            f"""SELECT fingerprint, src_port, src_ip, dst_ip, dst_port, protocol,
                      attack_name, severity, action, event_count, last_seen
               FROM daily_events
               WHERE alert_date = ? AND state IN ('pending','running')
                 AND src_ip = ? AND last_seen BETWEEN ? AND ?{legacy}""",
            (alert_date, ip, covered["t0"], covered["t1"]),
        ).fetchall()
        if not rows:
            continue
        # 只取候选事件真正用到的 (出口, 端口)，避免整窗大查询
        need = {ip: {_to_int(r["src_port"]) for r in rows
                     if _to_int(r["src_port"]) in ports}}
        spans = utils.claim_spans(lives, need, covered["t0"], covered["t1"])

        def _hit(r, spans=spans, holders=None) -> bool:
            if _to_int(r["src_port"]) not in ports:
                return False
            # 取不到映射区间就一条都不认：宁可让它回队列重分析一次，
            # 也不能凭"端口在集合里"把别人的告警划掉——那种错是无声的。
            if not spans:
                return False
            # 逐条核 (出口, 端口, 目的, 目的端口, 时刻)；
            # 时间容差与归因用同一个，否则会出现"归因认了、认领不认"的分裂。
            inner = utils.alert_inner_ip(r["last_seen"], r["src_ip"], r["src_port"],
                                         r["dst_ip"], r["dst_port"], spans, slack=slack)
            if inner is None:
                return False
            if not inner or holders is None:
                return True
            # 内网地址在账号之间回收，掉线没注销的会话还会残留：
            # 这一刻如果只有本账号在用这个地址，才算认领成立；
            # 有别人也在用（会话重叠），交给它自己的归因流程去判，不在这里猜。
            t = str(r["last_seen"])
            owners = {who for who, s0, s1 in holders.get(inner, [])
                      if s0 <= t <= s1}
            return owners == {account}

        inner_ips = {str(sp[4]) for lst in spans.values() for sp in lst if len(sp) > 4}
        holders = utils.ip_holders(sorted(inner_ips), covered["t0"],
                                   covered["t1"]) if inner_ips else None
        hits = [r["fingerprint"] for r in rows if _hit(r, holders=holders)]
        if append_to:
            for r in rows:
                if r["fingerprint"] != parent and _hit(r, holders=holders):
                    append_merged_alert(append_to, dict(r))
        for i in range(0, len(hits), 400):
            chunk = hits[i:i + 400]
            conn.executemany(
                """UPDATE daily_events SET state = 'done', is_processed = 1, processed_at = ?,
                   analysis_kind = 'related', lease_until = NULL, note = ?
                   WHERE fingerprint = ?""",
                [(now, note, fp) for fp in chunk],
            )
            marked += len(chunk)
    conn.commit()
    return marked


def _handoff(conn: sqlite3.Connection, ev: dict[str, Any], reason: str, report_path: Any) -> None:
    conn.execute(
        """INSERT OR REPLACE INTO handoffs
           (fingerprint, alert_date, subject, reason, score, report_path, created_at, resolved)
           VALUES (?,?,?,?,?,?,?,0)""",
        (ev["fingerprint"], ev["alert_date"], ev["src_ip"], reason,
         ev.get("risk_score", 0), report_path, fmt(datetime.now())),
    )


def _refresh_related(conn, changed, report_path, now, *, except_event=None):
    for event_id in changed:
        if event_id == except_event:
            continue
        total, covered = aggregation.refresh_group(conn, event_id)
        if total and covered == total:
            conn.execute("""UPDATE daily_events SET state='done',is_processed=1,processed_at=?,
                analysis_kind='related',report_path=?,note=?,attempts=0 WHERE fingerprint=?""",
                (now, report_path, "原始告警明细已覆盖", event_id))
        else:
            conn.execute("UPDATE daily_events SET note=?,report_path=? WHERE fingerprint=?",
                         (f"报告明细覆盖 {covered}/{total} 条，余下待处理", report_path, event_id))


def settle_forward(conn, event, receipt, forward):
    account = receipt.get("forward_account")
    if not account or receipt.get("error") or not forward.has_proofs(account):
        return 0
    path = receipt.get("report_path")
    reported = aggregation.reported_alerts(path)
    if not reported:
        return 0
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        changed = aggregation.add_report(
            conn, path, reported, event_date=event["alert_date"],
            allowed=lambda row: row["state"] == PENDING and not row["supplement_waiting"] and row["direction"] == "OUTBOUND"
            and row["identity_mode"] in ("nat", "unknown") and forward.can_cover(row["alert_key"], account, event),
        )
        _refresh_related(conn, changed, path, fmt(datetime.now()))
    covered = sum(changed.values())
    forward.covered += covered
    return covered


def settle(conn: sqlite3.Connection, ev: dict[str, Any], res: dict[str, Any]) -> int:
    """只结算报告附带的原始告警。剩余告警继续排队或明确移交。"""
    now = fmt(datetime.now())
    fp = ev["fingerprint"]
    report_path = res.get("report_path")
    reported = aggregation.reported_alerts(report_path) if not res.get("error") else {}
    if not conn.in_transaction:
        conn.execute("BEGIN IMMEDIATE")
    try:
        current=conn.execute("SELECT * FROM daily_events WHERE fingerprint=?",(fp,)).fetchone()
        if not current or current["state"]!=RUNNING or current["worker"]!=ev.get("worker"):
            conn.commit()
            return -1
        if not current["tracked"]:
            conn.execute("""UPDATE daily_events SET state='pending', worker=NULL, lease_until=NULL,
                note='旧聚合缺少可逐条对账的告警明细' WHERE fingerprint=?""",(fp,))
            conn.commit()
            return 0

        if res.get("kind") == "deferred":
            report_supplements.register(conn, ev, res["account"], current["worker"])
            conn.execute("""UPDATE daily_events SET state='pending',worker=NULL,lease_until=NULL,
                note='已登记，等待同账号报告的核验凭证',attempts=max(0,attempts-1) WHERE fingerprint=?""", (fp,))
            conn.commit()
            return 0

        def allowed(row):
            if row["event_id"]==fp:
                return True
            if row["state"]!=PENDING or row["supplement_waiting"]:
                return False
            if res.get("kind") in ("inbound","lateral"):
                return (row["src_ip"],row["dst_ip"]) in {tuple(p) for p in res.get("pairs",())}
            mode=current["identity_mode"]
            proven=mode in ("stable","lease") or (mode=="nat" and current["identity_scope"].startswith("span:"))
            return (res.get("kind")=="outbound" and proven and row["src_ip"]==current["src_ip"]
                    and row["identity_mode"]==mode and row["identity_scope"]==current["identity_scope"])

        changed = aggregation.add_report(conn, report_path, reported, allowed=allowed,
                                         event_date=current["alert_date"])
        _refresh_related(conn, changed, report_path, now, except_event=fp)

        total,covered=aggregation.refresh_group(conn,fp)
        complete=bool(total and total==covered)
        progressed=bool(changed[fp])
        attempts=0 if progressed else int(current["attempts"] or 0)
        handoff=res.get("handoff")
        error=res.get("error")
        if complete:
            state,note=DONE,res.get("note") or f"报告明细覆盖 {covered}/{total} 条"
        elif res.get("kind")=="skipped":
            state,note="excluded",str(res.get("note") or "按业务规则跳过")
        elif handoff or attempts>=config.MAX_ATTEMPTS:
            state=NEEDS_HUMAN
            note=str(handoff or error or res.get("note") or "报告缺少可对账明细")
            _handoff(conn,ev,note,report_path)
        else:
            state=PENDING
            note=(f"失败待重试：{error}" if error else f"报告明细覆盖 {covered}/{total} 条，余下待处理")
        conn.execute("""UPDATE daily_events SET state=?,is_processed=?,processed_at=?,analysis_kind=?,
            report_path=coalesce(?,report_path),note=?,lease_until=NULL,worker=NULL,last_error=?,attempts=?
            WHERE fingerprint=?""",
            (state,int(complete),now if complete else None,res.get("kind") if complete else None,
             report_path,note[:400],str(error)[:300] if error else None,attempts,fp))
        conn.commit()
        return sum(changed.values())
    except BaseException:
        conn.rollback()
        raise


# --------------------------------------------------------------------------
# Watchdog：回收僵尸任务
# --------------------------------------------------------------------------
def watchdog_scan(conn: sqlite3.Connection) -> dict[str, int]:
    """把「持租约但已过期」的任务捞回来，超重试次数的转人工。

    进程被 kill、断电、或某个 worker 卡死在一次查询上，都会留下这种任务。
    没有这一步，它们会永远停在 running：既不算完成，也永远不会再被捡起来。
    """
    now = fmt(datetime.now())
    rows = conn.execute(
        "SELECT fingerprint, alert_date, src_ip, attempts, risk_score FROM daily_events "
        "WHERE state = 'running' AND lease_until IS NOT NULL AND lease_until < ?",
        (now,),
    ).fetchall()
    requeued = handed = 0
    for row in rows:
        if (row["attempts"] or 0) >= config.MAX_ATTEMPTS:
            conn.execute(
                "UPDATE daily_events SET state = 'needs_human', lease_until = NULL, "
                "last_error = '租约超时且重试次数用尽' WHERE fingerprint = ?",
                (row["fingerprint"],),
            )
            conn.execute(
                """INSERT OR REPLACE INTO handoffs
                   (fingerprint, alert_date, subject, reason, score, report_path, created_at, resolved)
                   VALUES (?,?,?,?,?,NULL,?,0)""",
                (row["fingerprint"], row["alert_date"], row["src_ip"],
                 f"租约超时且已达 {config.MAX_ATTEMPTS} 次重试上限", row["risk_score"] or 0, now),
            )
            handed += 1
        else:
            conn.execute(
                "UPDATE daily_events SET state = 'pending', is_processed = 0, "
                "analysis_kind = NULL, lease_until = NULL, "
                "last_error = '租约超时，重新排队' WHERE fingerprint = ?",
                (row["fingerprint"],),
            )
            requeued += 1
    conn.commit()
    return {"requeued": requeued, "handed_off": handed}


# --------------------------------------------------------------------------
# Worker：纯函数，只产出文件与回执
# --------------------------------------------------------------------------

def _inner_candidates(ident: dict[str, Any] | None, exclude: str) -> list[str]:
    """从 NAT 还原结果里取出「使用者那台机器」可能的内网地址，最接近的排前面。

    只收内网私有地址：公网地址是出口，追它只能追到出口交换机。
    """
    if not ident:
        return []
    out: list[str] = []

    def add(ip: Any) -> None:
        ip = str(ip or "").strip()
        if not ip or ip == exclude or ip in out:
            return
        if not (utils.is_cgnat(ip) or ip.startswith("10.")):
            return
        out.append(ip)

    add(ident.get("dest_unique"))
    for atom in (ident.get("ambiguous_candidates") or []):
        add(atom.get("cgnat_ip"))
    for atom in (ident.get("nearest") or []):
        add(atom.get("cgnat_ip"))
    return out


def _device_section(ev: dict[str, Any],
                    ident: dict[str, Any] | None = None,
                    carrier: bool | None = None,
                    fixed_asset: FixedAssetEvidence | None = None) -> dict[str, Any] | None:
    """设备侧追溯：地址 → ARP 里的 MAC → 交换机端口 → 物理位置。

    "查不到账号"不等于"查不到东西"：直接分配公网地址的主机本来就没有登录记录，
    但它在交换机的 ARP/MAC 表里一定有痕迹。这条链能把范围从"某台服务器"
    缩到"某栋楼某个机柜的第几个口"。

    对 NAT 出口地址要先分清楚追的是谁：直接追公网地址，追到的是**出口网关设备**，
    不是使用者那台机器。因此 carrier=True（共享 NAT 出口）时只追 NAT 还原出的内网候选地址，
    内网候选未命中即止，绝不回退去查公网 NAT 网关本身的交换机端口。
    """
    if not config.DEVICE_DB:
        return None
    base = parse_ts(ev["last_seen"])
    t0 = base - timedelta(hours=config.WINDOW_HOURS)
    t1 = base + timedelta(hours=config.WINDOW_HOURS)

    inner = _inner_candidates(ident, ev["src_ip"])
    unique = bool(ident and ident.get("dest_unique")) or (
        len(inner) == 1 and not (ident or {}).get("ambiguous_candidates")
    )
    for ip in inner[:2]:        # 再多也还是猜，白花查询
        dev = utils.device_trace(ip, t0, t1)
        if dev and not dev.get("error") and dev.get("mac"):
            dev["traced_ip"] = ip
            dev["inner_unique"] = bool(unique and ip == inner[0])
            return dev

    if carrier is True or utils.is_shared_nat(ev["src_ip"], ev.get("last_seen")) or utils.is_guest_nat(ev["src_ip"]):
        return {"error": "NAT 还原后的内网地址在设备库无 ARP 记录", "inner_tried": inner[:2]} if inner else None

    dev = (fixed_asset.trace_device(t0, t1) if fixed_asset is not None
           else utils.device_trace(ev["src_ip"], t0, t1))
    if dev and inner:
        dev["inner_tried"] = inner[:2]
    return dev


# 三种「没归到人」的性质完全不同，分开放，省得人工在同一个目录里逐份找原因：
#   device_only  机器找到了，缺的只是账号
#   unresolved   有多个候选都成立，人还能接着判（有线索）
#   exhausted    数据源里就没有答案，不补数据重跑多少次都是这句
REASONS = {
    "ambiguous": "多个候选同时满足「流记录贴近告警」和「告警时刻有认证会话」，拒绝猜测",
    "multi_account": "同一地址在告警时刻有多个账号同时在线（固定 IP 被多人共用），不能判定是哪一个，拒绝猜测",
    "dest_unique": "目的地址把这个端口收敛到唯一一个使用者，但他当时没有认证会话；建议查该地址的上下线记录",
    "no_session": "已还原到具体内网地址，但该地址在告警时刻没有认证会话（该地址当天有其它时段记录，可能是地址被回收换了人）",
    "no_coverage": "已还原到具体内网地址，但该网段在认证库里全天零记录（未纳入认证/ARP 采集）——属数据源缺失，补数据前重跑无意义",
    "no_record": "该端口在告警前后没有任何 NAT 流记录，很可能是采集缺口",
    "guest_pool": "访客地址池（第 7 类）：固定公网 IP 背后几十台设备都不认证，按 IP 无法指人",
    # 这里只能写"没有 NAT 映射"这个事实。「不是 NAT 出口」推不出「它是服务器」——
    # 固定 IP 终端同样不经过 NAT，两者在流表里长得一模一样。实体类型必须由
    # ARP / 交换机端口 / 认证记录说话，所以在拿到这些证据之前不下结论。
    "not_nat": "该地址没有任何 NAT 映射记录（±24 小时内 iwan_flow、nat_logs 均为空），"
               "也不在配置的出口段内，可以确定它不是 CGNAT 用户；"
               "但「固定设备」还是「固定 IP 账号」，仅凭这一点判不了",
    "fixed_public": "告警时段的证据支持该地址固定使用，本次未定位到账号或具体设备。",
}
TITLES = {
    "unresolved": "身份未能归属的告警",
    "device_only": "已定位到设备，未关联账号",
    "exhausted": "现有数据源已穷尽，无法归属",
}


# 八类清单改判时用的两条固定说法。写成常量，是因为报告正文（判定说明）也要按
# 这两条分支写不同的解释——两处若各写一份，早晚会改歪一处。
REASON_BRAS = (
    "八类清单判为第 1 类「动态分配」（BRAS 拨号地址），背后一定有账号；"
    "这类地址不经过 NAT，要查 BRAS 的会话和上下线记录，查 NAT 映射查不到"
)
REASON_NETDEV = (
    "八类清单判为第 3 类「网络设备」，背后本来没有账号；"
    "要落到具体设备，需查资产台账或设备命名规则"
)


def classify_unresolved(ident: dict[str, Any], device: dict[str, Any] | None,
                        carrier: bool | None,
                        prior: dict[str, Any] | None = None) -> tuple[str, str]:
    """给「没归到人」的事件定性质，返回 (kind, reason)。

    三类的区别是**下一步动作**，不是查到多少：
      device_only  机器找到了，缺账号   → 查资产台账
      unresolved   多个候选都成立        → 人看报告，还能判
      exhausted    数据源里没有答案      → 催数据，重跑无用

    设备侧追溯命中分两种：追公网地址命中的是**出口设备**，那不算找到了使用者；
    追 NAT 还原出的内网地址命中的才是那台机器，而且必须当时只有一个候选才算数。

    prior 是八类清单对这个地址的直接结论（utils.ip_prior）。让它参与是因为
    「没有 NAT 映射」这句话本身不含"背后有没有人"，而两种完全相反的情况
    都落在这一句上：
      - 第 1 类动态分配是 BRAS 拨号地址，背后一定有账号，只是这条链不走 NAT；
      - 第 3 类网络设备反过来，背后本来就没有账号。
    不查清单，前者会被当成"判不了"，让人白跑一趟资产台账。
    """
    device_only = bool(
        device and not device.get("error") and device.get("mac")
        and (
            carrier is False
            or (device.get("traced_ip") and device.get("inner_unique"))
        )
    )
    outcome = str(ident.get("outcome") or "")
    if device_only:
        # 「这一刻没有账号」不等于「这个地址没有账号」：自动分配的地址会在用户之间
        # 回收，换人之间有几十秒到几十分钟的空档。写清楚是哪种"没有"，读者才不会
        # 以为缺数据。
        owner = str(ident.get("owner_in_window") or "")
        if owner:
            return "device_only", (
                f"已定位到设备（MAC / 端口）；告警时刻该地址没有绑定账号"
                f"（同窗口内属于 {owner}，但那一刻是绑定空档）")
        return "device_only", "已定位到设备（MAC / 端口），认证库里没有这个地址的账号"
    if outcome in ("ambiguous", "dest_unique", "multi_account"):
        # 两者都有明确的"还能查"的方向：前者是几个人里挑不出来，
        # 后者是已经圈到一个人、只差他的上下线记录。
        return "unresolved", REASONS[outcome]
    # 走到这里说明 NAT 那条链已经到头了，还剩的线索只有八类清单本身。
    # 只在"要落到穷尽"时才用清单改判，不抢前面几档的结论。
    try:
        cls = int((prior or {}).get("class_no") or 0)
    except (TypeError, ValueError):
        cls = 0
    if cls == 1:
        return "unresolved", REASON_BRAS
    if cls == 3:
        return "exhausted", REASON_NETDEV
    return "exhausted", REASONS.get(outcome, "现有数据源无法还原到具体使用者")


def _write_unresolved(
    ev: dict[str, Any],
    chain: list[str],
    path: Path,
    carrier: bool,
    peers: list[tuple] | None = None,
    totals: dict[str, int] | None = None,
    device: dict[str, Any] | None = None,
    kind: str = "unresolved",
    reason: str = "",
) -> None:
    title = TITLES.get(kind, TITLES["unresolved"])
    md = utils.Md(title)
    md.p(f"- **事件**: `{ev['src_ip']}:{ev['src_port']}` → `{ev['dst_ip']}:{ev['dst_port']}`（{ev['attack_name']}）")
    md.p(f"- **最后发生**: `{ev['last_seen']}`，共 {ev['event_count']} 次")
    md.p(f"- **方向**: {'出向（内 → 外）' if ev['direction'] == 'OUTBOUND' else ev['direction']}")
    if reason:
        md.p(f"- **未归属原因**: {reason}")

    if graph.should_draw(ev.get("risk_score")):
        model = graph.build_unresolved(
            ev["src_ip"], peers=peers, dests=(totals or {}).get("dests", 0),
            kinds=(totals or {}).get("kinds", 0), window=ev["alert_date"], carrier=carrier,
        )
        md.section("外联扩散图")
        try:
            md.image(graph.save(model, path)["png"], "外联扩散图")
        except Exception as exc:  # noqa: BLE001 - 画图失败不能拖垮报告
            utils.record_error("graph", kind, f"{type(exc).__name__}: {exc}")
            md.p(f"- *溯源图生成失败：{exc}*")

    md.section("定位过程")
    chain_lines = list(chain or ["无可用定位路径"])
    has_valid_dev = bool(
        device and not device.get("error") and device.get("mac")
        and not (carrier and not device.get("traced_ip"))
    )
    has_routed_dev = bool(
        not has_valid_dev and device and device.get("verdict") == "routed"
        and device.get("route") and not (carrier and not device.get("traced_ip"))
    )
    if not has_valid_dev and not has_routed_dev and device and device.get("error"):
        if device.get("inner_tried"):
            addrs = "`、`".join(device["inner_tried"])
            chain_lines.append(f"设备库核查：已对还原出的内网地址 `{addrs}` 查询交换机 ARP 表，均无记录（不在纳管范围）")
        elif not carrier:
            chain_lines.append(f"设备库核查：{device['error']}")
    md.bullets(chain_lines)

    # 八类清单是"这台地址是什么"的唯一权威依据。清单里没有它时，只能给
    # 段级先验（明确标注是推断），不能顺着"不是 NAT 出口"往下推成"服务器"。
    prior = utils.ip_prior(ev["src_ip"])
    md.section("分类核对（八类清单）")
    if prior["in_table"]:
        md.p(f"- 清单收录了该地址：**第 {prior['class_no']} 类 {prior['class_name']}**"
             + (f"（终判类型 `{prior['kind']}`）" if prior["kind"] else "") + "。")
        if prior["evidence"]:
            md.p(f"- 判据：{prior['evidence']}。")
    else:
        md.p("- 八类清单未收录该地址（建表期未形成确定分类）。")
        reg = prior.get("registry")
        if reg:
            tail = ("登记给 CERNET 区域节点，本校仅使用其中部分子段（边界需实测确认）。"
                    if reg["kind"] == "regional"
                    else "属本校自有注册段，未收录属于采集缺口。")
            md.p(f"- 网段归属：`{reg['block']}`（{reg['name']}）——{tail}")
        if prior["enough"]:
            total24 = sum(prior["net24_dist"].values())
            md.p(f"- 同 /24（`{prior['net24']}`）已判 {total24} 个地址（有效样本 {prior['net24_sample']} 个），"
                 f"其中 {prior['prior_ratio']:.0%} 属第 {prior['prior_no']} 类「{prior['prior_name']}」。")
            md.note(
                "WARNING",
                f"按段级先验，该地址大概率属第 {prior['prior_no']} 类「{prior['prior_name']}」，"
                "但本地址缺少直接证据，仅作排查方向参考。",
            )
        else:
            md.p(f"- 同 /24（`{prior['net24']}`）有效已判样本仅 {prior['net24_sample']} 个，不做段级推断；"
                 "需补充该网段交换机 ARP 或有线认证日志。")

    t_lo = parse_ts(ev["last_seen"]) - timedelta(hours=config.WINDOW_HOURS)
    t_hi = parse_ts(ev["last_seen"]) + timedelta(hours=config.WINDOW_HOURS)
    ev_port = ev.get("identity_port") or ev.get("src_port")
    if carrier is False:
        raw = utils.raw_alerts(ev["src_ip"], t_lo, t_hi, role="src", limit=50)
    else:
        # 共享出口或未确认独占地址：绝不能裸取整 IP 的 50 条告警（会混入同出口其他师生的无关流量），
        # 严格限定到本次事件的源端口（或同目的地址+攻击名）。
        port_sql = ""
        if ev_port not in (None, "", 0, "0") and str(ev_port).isdigit() and int(ev_port) > 0:
            port_sql = f" AND SrcPort = {int(ev_port)}"
        elif ev.get("dst_ip"):
            port_sql = f" AND DstIPAddr = toIPv4('{utils.check_ip(ev['dst_ip'])}')"
        r_rows = utils.ch_soft(
            f"""
            SELECT toString(timestamp), toString(SrcIPAddr), toString(SrcPort),
                   toString(DstIPAddr), toString(DstPort), Protocol, AttackName,
                   Severity, Action, source_ip
            FROM logs_db.huawei_ips_logs
            WHERE SrcIPAddr = toIPv4('{utils.check_ip(ev['src_ip'])}')
              {port_sql}
              AND timestamp BETWEEN '{fmt(t_lo)}' AND '{fmt(t_hi)}'
            ORDER BY timestamp DESC
            LIMIT 50
            FORMAT TSV
            """
        )
        raw = [
            {
                "time": r[0], "src_ip": r[1], "src_port": r[2],
                "dst_ip": r[3], "dst_port": r[4], "protocol": r[5],
                "attack": r[6], "severity": r[7], "action": r[8],
                "device": r[9] if len(r) > 9 else "",
            }
            for r in r_rows if len(r) >= 9
        ]
    if raw:
        utils.alert_section(md, raw)

    if has_valid_dev and device:
        md.section("物理位置（设备侧追溯）")
        if device.get("traced_ip"):
            md.p(f"- **追溯对象**：NAT 还原出的内网地址 `{device['traced_ip']}`")
        v_disp = utils.format_vlan(device.get("vlan"), device.get("vlan_name") or "") or "未知"
        dev_rows = [
            ("MAC", f"`{device['mac']}`" + (f"（{device['vm_vendor']} 虚拟网卡 OUI）" if device.get("vm_vendor") else "")),
            ("ARP 出现在", f"`{device['arp_on']}`"),
            ("VLAN", f"`{v_disp}`"),
            ("ARP 取样窗口", f"`{device['arp_window']}`"),
        ]
        if device.get("wireless") and device["wireless"].get("ap_display"):
            wl = device["wireless"]
            dev_rows.append(("无线控制器定位", f"AP `{wl['ap_display']}`" + (f"（AC `{wl['ac']}`）" if wl.get("ac") else "")))
        if device.get("ipv6"):
            dev_rows.append(("双栈 IPv6 佐证", "、".join(f"`{x['ipv6']}`" for x in device["ipv6"][:3])))
        md.table(["项", "值"], dev_rows)
        md.p(f"- **定位结论**：{device['location']}（可信度：{device['confidence']}）")
        if device.get("note"):
            md.p(f"- {device['note']}")
        hops = device.get("descend") or []
        if hops:
            md.p(f"- **逐跳下钻轨迹**（自 `{device.get('descend_start', '')}` 起）：")
            md.table(
                ["层", "设备 / 端口", "同口 MAC 数", "对端依据", "结论"],
                [
                    (
                        str(idx_h),
                        f"`{h['device']}` / {h['port']}" + (f"（成员 `{h['member_port']}`）" if h.get("member_port") else ""),
                        str(h["macs"]) if h.get("macs") is not None else "查询失败",
                        (h.get("desc") or "—") + ("（LLDP）" if h.get("peer_src") == "lldp" else ""),
                        h.get("note") or h.get("verdict") or "",
                    )
                    for idx_h, h in enumerate(hops, 1)
                ],
            )
        if device.get("candidates"):
            md.table(
                ["交换机", "端口", "角色", "同口 MAC 数", "VLAN"],
                [(c["device"], c["port"], c["role"], c["macs"], c["vlan"])
                 for c in device["candidates"][:6]],
            )
        owners = utils.identity_by_mac(device["mac"]) if device.get("mac") else []
        if owners:
            md.p("- **曾关联该 MAC 的历史账号/台账线索**（仅作资产责任人排查参考，非告警当刻实名认定）：")
            md.table(
                ["账号", "关联地址/来源", "会话开始", "最后活动/更新"],
                [(o["username"], o["ip"], o["start"], o["last"]) for o in owners[:5]],
            )
        if device.get("traced_ip") and not device.get("inner_unique"):
            md.note(
                "NOTE",
                f"告警时刻存在多个内网候选，上表追的是时间最贴近的 `{device['traced_ip']}`，仅作线索。",
            )
    elif has_routed_dev and device:
        rt = device["route"]
        md.section("物理位置（三层路由边界追溯）")
        if device.get("traced_ip"):
            md.p(f"- **追溯对象**：NAT 还原出的内网地址 `{device['traced_ip']}`")
        v_disp = utils.format_vlan(rt.get("vlan"), rt.get("vlan_name") or "")
        rt_rows = [
            ("核心路由设备", f"`{rt['router']}`"),
            ("最长匹配网段", f"`{rt['matched_cidr']}`（协议 `{rt.get('protocol') or '未知'}`）"),
            ("出接口 / VLAN", f"`{rt.get('interface') or '—'}`" + (f" / VLAN {v_disp}" if v_disp else "")),
            ("下一跳网关", f"`{rt.get('next_hop') or '直连'}`"
                           + (f"（端口 `{rt['next_hop_port']}`）" if rt.get("next_hop_port") else "")),
        ]
        if rt.get("next_hop_desc"):
            rt_rows.append(("下一跳链路描述", f"`{rt['next_hop_desc']}`"))
        if rt.get("next_hop") and rt.get("next_hop") != "0.0.0.0":
            rt_rows.append(("下一跳纳管状态", utils.ledger_clause(rt.get("next_hop_ledger"))))
        md.table(["项", "值"], rt_rows)
        md.p(f"- **定位结论**：{device.get('location')}（可信度：{device.get('confidence')}）")

    md.section("下一步处置指引")
    if kind == "device_only":
        md.p("- 已定位到物理设备（MAC / VLAN / 交换机端口见上），结合机房资产台账或接入交换机端口登记表即可落实责任人。")
    elif kind == "unresolved":
        if reason == REASON_BRAS:
            md.p("- 该地址属 BRAS 动态拨号池（不走 CGNAT），请按告警时间点查询 BRAS 拨号会话表（`bras_user_info`）获取在线账号。")
        elif reason == REASONS.get("dest_unique"):
            md.p("- NAT 五元组已唯一锁定内网地址，仅缺告警时刻的认证心跳；请核查该内网 IP 当日上下线记录确认持有人。")
        else:
            md.p("- 同一 NAT 端口存在多个近似候选，系统按 Fail-Closed 原则拒绝猜测；请结合上方候选偏差秒数及各账号同期外联行为人工甄别。")
    elif kind == "exhausted":
        if carrier and reason == REASONS.get("no_record"):
            md.p("- NAT 出口在告警时刻附近无对应端口流记录（会话老化或采集缺口），在补充底层流采集前重跑结果不变。")
        elif reason == REASON_NETDEV:
            md.p("- 该地址属网络基础设施设备（无个人账号），请直接核查网络设备资产台账。")
        else:
            md.p("- 现有认证库、NAT 流表与交换机 ARP 表均无匹配记录，需补充该网段的接入交换机 ARP 或准入认证日志后再排查。")

    _dests = int((totals or {}).get("dests", 0))
    _kinds = int((totals or {}).get("kinds", 0))
    if peers and (len(peers) > 1 or _dests > 1):
        md.section("该源当日的全部对外行为")
        md.p(
            f"> 此源当日共 **{_kinds or len(peers)}** 类对外告警、触达 **{_dests}** 个外部地址"
            "（同源事件已归并至本报告）："
        )
        md.table(
            ["目的 IP", "端口", "攻击手法", "次数", "首次", "末次"],
            [(r[0], r[1], f"`{r[2]}`", r[3], r[4], r[5]) for r in peers[:15]],
        )
        if _dests >= 5:
            md.note(
                "IMPORTANT",
                f"该源当日对 **{_dests}** 个外部地址发起 {_kinds} 类告警，呈明显对外扩散特征，"
                "疑似失陷跳板或扫描节点，请优先排查主机进程、计划任务与近期登录日志。",
            )
    utils.save_report(path, md.text())
    utils.save_evidence(
        path,
        {
            "kind": kind,
            "reason": reason,
            "subject": ev["src_ip"],
            "alert_time": ev["last_seen"],
            "direction": ev["direction"],
            "is_nat_carrier": carrier,
            "event_count": ev["event_count"],
            "dests": (totals or {}).get("dests", 0),
            "kinds": (totals or {}).get("kinds", 0),
            "risk_tags": (["公网服务器对外攻击"] if carrier is False
                          else ["NAT 出口属性未判定"] if carrier is None else []),
            "query_errors": utils.take_errors(),
            # 设备侧追溯结果：物理位置与可信度，供人工/LLM 直接使用
            "device_mac": (device or {}).get("mac"),
            "device_arp_on": (device or {}).get("arp_on"),
            "device_location": (device or {}).get("location"),
            "device_confidence": (device or {}).get("confidence"),
            "device_error": (device or {}).get("error"),
            # 追的是哪个地址：内网地址才是使用者那台机器，公网地址只是出口
            "device_traced_ip": (device or {}).get("traced_ip"),
            "device_is_inner": bool((device or {}).get("traced_ip")),
            "device_inner_unique": bool((device or {}).get("inner_unique")),
            "device_inner_tried": (device or {}).get("inner_tried") or [],
            "raw_alerts": raw,
            "coverage_receipts": {},
            "device_mac_owners": (utils.identity_by_mac(device["mac"])[:5]
                                  if (device or {}).get("mac") else []),
        },
    )


# --------------------------------------------------------------------------
# 一个账号一天一份报告：第一份走全流程，后续只做"轻量归属"
# --------------------------------------------------------------------------
# 背景：出向事件的合并键是 (公网出口, 端口)，因为出口后面是几百个人。于是同一个
# 账号换一个 NAT 端口就是一条新任务，而报告的"认领范围"来自 nat_pairs（上限
# 8000 条，重度用户远远不够），截断掉的端口没人认领 → 又开一份报告 → 又截断。
# 实测一天 578 份出向报告只对应 66 个账号，demo_account_02 一个人 184 份，每份都把
# 同一个 12 小时窗口重扫一遍。
#
# 现在改成：账号 + 自然日 是报告的唯一单位。
#   * 第一份：照旧跑全流程（画像、流量、图、告警清单）。
#   * 后续：仍然做一次 NAT 反查（几秒钟，这是唯一能证明"还是这个人"的手段），
#     确认同账号后，只把这条告警追加到已存在报告末尾，不再重跑全流程。
#
# 为什么不干脆按账号的端口集合把当天剩下的事件全标掉：端口会回收。同一个端口
# 上午属于 A、下午可能属于 B，按端口集合横扫一天必然指错人。所以每条并入的
# 告警都必须自己过一次时间+端口校验。
_MEMO_LOCK = threading.RLock()
_ACCOUNT_MEMO: dict[tuple[str, str], dict[str, Any]] = {}
# 每个账号一把"正在跑全流程"的锁：并发下同一个人的几条告警会被同时认领，
# 不串行化就会同时各出一份报告（实测 6 并发会出 6 份）。
_BUILD_LOCKS: dict[tuple[str, str], threading.Lock] = {}
MERGED_HEADER = "## 附：同账号并入的告警"
MERGED_NOTE = (
    "> 下列告警发生在同一天、由同一账号产生，每条都单独做过 NAT 端口 + 时刻校验后"
    "并入本报告，不再单独出报告。合并只影响报告的份数，不影响归属本身。"
)
MERGED_TABLE_HEAD = (
    "| 时间 | 源地址 | 源端口 | 目的地址 | 目的端口 | 协议 | 攻击手法 | 级别 | 动作 | 次数 |\n"
    "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |"
)


def _build_lock(account: str, alert_date: str) -> threading.Lock:
    with _MEMO_LOCK:
        return _BUILD_LOCKS.setdefault((account, alert_date), threading.Lock())


@contextmanager
def _account_report_slot(account, alert_date, *, defer):
    lock = _build_lock(account, alert_date)
    acquired = lock.acquire(blocking=not defer)
    try:
        yield acquired
    finally:
        if acquired:
            lock.release()


def _merge_into_account(ev: dict[str, Any], account: str, memo: dict[str, Any],
                        receipt: dict[str, Any],
                        cgnat_ip: str | None = None) -> dict[str, Any]:
    """轻量归属：把这条已验明属于该账号的告警并进既有报告，不再跑全流程。"""
    port = _to_int(ev.get("identity_port") or ev.get("src_port"))
    appended = append_merged_alert(memo["report_path"], ev)
    new_ports = {ev["src_ip"]: [port] if port >= 0 else []}
    account_memo_register(account, ev["alert_date"], memo["report_path"],
                          memo.get("t0"), memo.get("t1"), new_ports)
    receipt.update(kind="related", report_path=memo["report_path"],
                   note=f"并入 {Path(memo['report_path']).name}（同账号当日已出报告）")
    receipt["account"] = account
    receipt["account_report"] = {
        "report_path": memo["report_path"],
        "t0": memo.get("t0"), "t1": memo.get("t1"),
        "ports": new_ports,
    }
    # 认领范围只给"这一条刚验过的端口"，窗口只给告警附近一小段（NAT_MATCH_TOLERANCE）：
    # 端口会回收，同一个端口几小时后可能属于别人，按 ±6 小时横扫一样会指错人。
    tol = max(int(config.NAT_MATCH_TOLERANCE), 60)
    anchor = parse_ts(ev["last_seen"])
    receipt["covered"] = {
        "src_ip": ev["src_ip"],
        "t0": fmt(anchor - timedelta(seconds=tol)),
        "t1": fmt(anchor + timedelta(seconds=tol)),
        "ports": {ev["src_ip"]: [port]} if port >= 0 else {},
        "whole_ip": False,
        "account": account,
        "lives": ([{"ip": cgnat_ip,
                    "start": fmt(anchor - timedelta(seconds=tol)),
                    "end": fmt(anchor + timedelta(seconds=tol))}] if cgnat_ip else []),
    }
    if appended:
        receipt["note"] += "，告警已追加到该报告"
    return receipt


def account_memo_get(account: str, alert_date: str) -> dict[str, Any] | None:
    if not account:
        return None
    with _MEMO_LOCK:
        item = _ACCOUNT_MEMO.get((account, alert_date))
        if not item:
            return None
        return {
            "report_path": item.get("report_path"),
            "t0": item.get("t0"),
            "t1": item.get("t1"),
            "whole_ip": bool(item.get("whole_ip")),
            "ports": {ip: set(v) for ip, v in (item.get("ports") or {}).items()},
        }


def account_memo_register(account: str, alert_date: str, report_path: str,
                          t0: str | None, t1: str | None,
                          ports: dict[str, Any] | None = None,
                          whole_ip: bool = False) -> None:
    with _MEMO_LOCK:
        item = _ACCOUNT_MEMO.setdefault((account, alert_date), {})
        item["report_path"] = report_path
        item["t0"], item["t1"] = t0, t1
        item["whole_ip"] = item.get("whole_ip") or whole_ip
        bucket = item.setdefault("ports", {})
        for ip, values in (ports or {}).items():
            bucket.setdefault(str(ip), set()).update(
                int(v) for v in values if str(v).isdigit())


def _merged_row(ev: dict[str, Any]) -> str:
    """并入告警在报告里的那一行（事件级聚合行，不再展开原始告警）。"""
    cells = [
        str(ev.get("last_seen") or ""),
        str(ev.get("src_ip") or ""),
        str(ev.get("src_port") or ""),
        str(ev.get("dst_ip") or ""),
        str(ev.get("dst_port") or ""),
        str(ev.get("protocol") or ""),
        f"`{ev.get('attack_name') or ''}`",
        str(ev.get("severity") or ""),
        str(ev.get("action") or ""),
        str(ev.get("event_count") or ""),
    ]
    return "| " + " | ".join(cells) + " |"


def append_merged_alert(report_path: str, ev: dict[str, Any]) -> bool:
    """把一条已确认属于该账号的告警追加到既有报告末尾。幂等。"""
    p = Path(report_path)
    if not p.exists():
        return False
    row = _merged_row(ev)
    with _MEMO_LOCK:
        text = p.read_text(encoding="utf-8")
        if row in text:              # 重试/重复触发时不要写第二遍
            return False
        if MERGED_HEADER in text:
            text = text.rstrip() + "\n" + row + "\n"
        else:
            text = (text.rstrip() + "\n\n" + MERGED_HEADER + "\n\n"
                    + MERGED_NOTE + "\n\n" + MERGED_TABLE_HEAD + "\n" + row + "\n")
        p.write_text(text, encoding="utf-8")
        _touch_sidecar(report_path, ev)
        return True


def _touch_sidecar(report_path: str, ev: dict[str, Any]) -> None:
    """把并入的告警同时记进 .md.json，前端/后续脚本读 JSON 时不会漏。"""
    side = Path(report_path + ".json")
    if not side.exists():
        return
    try:
        data = json.loads(side.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 - sidecar 坏了不能影响报告
        return
    merged = data.setdefault("merged_alerts", [])
    key = [str(ev.get("last_seen") or ""), str(ev.get("src_ip") or ""),
           str(ev.get("src_port") or ""), str(ev.get("dst_ip") or ""),
           str(ev.get("dst_port") or ""), str(ev.get("fingerprint") or "")]
    if key in merged:
        return
    merged.append(key)
    data["merged_count"] = len(merged)
    # 同步并入事件的攻击签名、等级、动作与命中次数，确保后续评分排序与检索不会漏掉高危并入事件
    details = data.setdefault("merged_alert_details", [])
    details.append({
        "time": str(ev.get("last_seen") or ""),
        "src_ip": str(ev.get("src_ip") or ""),
        "src_port": str(ev.get("src_port") or ""),
        "dst_ip": str(ev.get("dst_ip") or ""),
        "dst_port": str(ev.get("dst_port") or ""),
        "protocol": str(ev.get("protocol") or ""),
        "attack": str(ev.get("attack_name") or ""),
        "severity": str(ev.get("severity") or ""),
        "action": str(ev.get("action") or ""),
        "count": int(ev.get("event_count") or 1),
        "fingerprint": str(ev.get("fingerprint") or ""),
    })
    data["alert_total"] = int(data.get("alert_total") or 0) + int(ev.get("event_count") or 1)
    side.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def _load_account_reports(conn: sqlite3.Connection, alert_date: str) -> int:
    """把当日已出过报告的账号装进内存表，跨进程续跑时也能接上。"""
    loaded = 0
    for row in conn.execute(
        "SELECT account, report_path, t0, t1, ips, ports, events, merged "
        "FROM account_reports WHERE alert_date = ?", (alert_date,)
    ).fetchall():
        if not row["report_path"] or not os.path.exists(row["report_path"]):
            continue
        try:
            ports = json.loads(row["ports"] or "{}")
        except Exception:  # noqa: BLE001
            ports = {}
        account_memo_register(row["account"], alert_date, row["report_path"],
                              row["t0"], row["t1"], ports, whole_ip=False)
        loaded += 1
    return loaded


def backfill_account_reports(conn: sqlite3.Connection, alert_date: str | None,
                             report_dir: str = "behavior_report") -> dict[str, int]:
    """把目录里已有的出向报告登记成「该账号当日已出过报告」。

    改口径之后接着跑老日期时会用到：不登记的话，已经出过报告的账号会被再出一份，
    等于换个方式重复。同一账号有多份旧报告时只留最早的（其余仍在磁盘上，
    只是不再作为合并目标）。
    """
    best: dict[str, dict[str, Any]] = {}
    scanned = 0
    duplicates = 0
    for side in sorted(Path(report_dir).rglob("*.md.json")):
        if any(part.startswith("_") for part in side.parts):
            continue
        try:
            ev = json.loads(side.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            continue
        if ev.get("kind") != "outbound":
            continue
        account = ev.get("subject")
        window = ev.get("window") or []
        alert_time = str(ev.get("alert_time") or "")
        if not account or len(window) != 2:
            continue
        if alert_date and alert_time[:10] != alert_date:
            continue
        scanned += 1
        ports = {str(ip): [int(p) for p in vals]
                 for ip, vals in (ev.get("nat_ports") or {}).items()}
        item = {"report_path": str(side)[:-5], "t0": window[0], "t1": window[1],
                "ports": ports, "alert_time": alert_time,
                "merged": len(ev.get("merged_alerts") or [])}
        prev = best.get(account)
        if prev is None:
            best[account] = item
        else:
            duplicates += 1
            if alert_time < prev["alert_time"]:
                best[account] = item
    now = fmt(datetime.now())
    for account, item in best.items():
        date = alert_date or item["alert_time"][:10]
        conn.execute(
            """INSERT INTO account_reports
                 (account, alert_date, report_path, t0, t1, ips, ports, events, merged,
                  created_at, updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(account, alert_date) DO UPDATE SET
                 report_path = excluded.report_path,
                 t0 = excluded.t0, t1 = excluded.t1,
                 ips = excluded.ips, ports = excluded.ports,
                 merged = excluded.merged, updated_at = excluded.updated_at""",
            (account, date, item["report_path"], item["t0"], item["t1"],
             json.dumps(sorted(item["ports"]), ensure_ascii=False),
             json.dumps(item["ports"], ensure_ascii=False),
             max(1, item["merged"] + 1), item["merged"], now, now),
        )
    conn.commit()
    return {"scanned": scanned, "accounts": len(best), "duplicates": duplicates}


def save_account_report(conn: sqlite3.Connection, account: str, alert_date: str,
                        info: dict[str, Any], merged: bool = False) -> None:
    """把「这个账号当日已有报告」记进状态库（唯一一处写库，仍在 Router 线程）。"""
    if not account or not info.get("report_path"):
        return
    now = fmt(datetime.now())
    ports = {str(ip): sorted(int(p) for p in vals)
             for ip, vals in (info.get("ports") or {}).items() if vals}
    ips = sorted(ports)
    conn.execute(
        """INSERT INTO account_reports
             (account, alert_date, report_path, t0, t1, ips, ports, events, merged,
              created_at, updated_at)
           VALUES (?,?,?,?,?,?,?,1,?,?,?)
           ON CONFLICT(account, alert_date) DO UPDATE SET
             report_path = excluded.report_path,
             t0 = coalesce(account_reports.t0, excluded.t0),
             t1 = coalesce(account_reports.t1, excluded.t1),
             ips = excluded.ips,
             ports = excluded.ports,
             events = account_reports.events + 1,
             merged = account_reports.merged + excluded.merged,
             updated_at = excluded.updated_at""",
        (account, alert_date, info["report_path"], info.get("t0"), info.get("t1"),
         json.dumps(ips, ensure_ascii=False), json.dumps(ports, ensure_ascii=False),
         1 if merged else 0, now, now),
    )
    conn.commit()


class FixedAssetEvidence:
    """Share positive device observations for one address, day and verified period."""

    def __init__(self, ip: str, first: str, last: str) -> None:
        self.ip = ip
        self.first = first
        self.last = last
        self.lookups = 0
        self.reuses = 0
        self._observations: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    def trace_device(self, t0: datetime, t1: datetime) -> dict[str, Any]:
        first = max(fmt(t0), self.first)
        last = min(fmt(t1), self.last)
        with self._lock:
            for seen, observation in self._observations.items():
                if first <= seen <= last:
                    self.reuses += 1
                    return deepcopy(observation)

            self.lookups += 1
            observation = utils.device_trace(self.ip, t0, t1)
            seen = str(observation.get("mac_observed_at") or "")[:19]
            if (first <= seen <= last and seen == str(observation.get("arp_time") or "")[:19]
                    and observation.get("mac")
                    and not observation.get("error") and not observation.get("query_failed")):
                self._observations[seen] = deepcopy(observation)
            return observation


def prepare_fixed_assets(jobs: list[dict[str, Any]], roles: dict) -> list[FixedAssetEvidence]:
    """Attach reusable device evidence to eligible jobs without combining events."""
    assets: dict[tuple[str, str, str, str], FixedAssetEvidence] = {}
    for job in jobs:
        ev = job["event"]
        kind = job["kind"]
        if kind == "inbound":
            ip = ev["dst_ip"]
        elif kind == "outbound" and ev.get("identity_mode") == "stable":
            ip = ev["src_ip"]
        else:
            continue

        evidence = roles.get(ip, {})
        if not evidence.get("stable") or not ev.get("tracked"):
            continue
        if utils.single_host_class(ip) not in (2, 3) or utils.is_guest_nat(ip) or utils.ip_verdict(ip).get("shared"):
            continue

        for first, last, *_ in evidence["stable"]:
            if not first <= ev["first_seen"] <= ev["last_seen"] <= last:
                continue
            # A shared observation anywhere in this period invalidates reuse across it.
            if any(lo <= last and first <= hi for lo, hi, *_ in evidence.get("shared", ())):
                continue
            key = (ev["alert_date"], ip, first, last)
            if key not in assets:
                assets[key] = FixedAssetEvidence(ip, first, last)
            job["fixed_asset"] = assets[key]
            break
    return list(assets.values())


def run_job(job: dict[str, Any]) -> dict[str, Any]:
    """Worker 主体。约定：只看 job，只写文件，绝不写状态库。"""
    ev = job["event"]
    report_dir = Path(job["report_dir"])
    # 时间戳只到秒，并发下同一秒开工的两个任务会算出同一个文件名，后写的直接覆盖前面的报告。
    # 实测被覆盖 160 份（未归属 128、入向 27、出口耗尽 5）。带上事件指纹前 8 位做区分，
    # 指纹本身就是主键，同一个任务重跑得到的名字也一致。
    stamp = f"{datetime.now():%Y%m%d_%H%M%S}_{ev['fingerprint'][:8]}"
    kind = job["kind"]
    fixed_asset = job.get("fixed_asset")
    receipt: dict[str, Any] = {"fingerprint": ev["fingerprint"], "kind": kind,
                               "report_path": None, "note": "", "pairs": []}

    if kind == "skip":
        receipt.update(kind="skipped", note="外部到外部，不处理")
        return receipt

    # 告警本身没有地址（两侧都是 0.0.0.0 / 空）时，任何溯源都无从下手：
    # 这是聚合时字段缺失留下的行，不是"查不到"，是"没有可查的东西"。
    # 这种行以前会一路走到解析 IP 的地方炸 IndexError，然后进重试队列。
    if ev.get("src_ip") in ("", "0.0.0.0", None) and ev.get("dst_ip") in ("", "0.0.0.0", None):
        receipt.update(kind="skipped", note="告警本身没有地址（0.0.0.0），无法溯源")
        return receipt

    if kind in ("inbound", "lateral"):
        path = utils.ensure_dir(report_dir / "inbound") / f"{kind}_{ev['src_ip']}_{ev['dst_ip']}_{stamp}.md"
        fixed_options = {"fixed_device_trace": fixed_asset.trace_device} if fixed_asset is not None else {}
        evidence = analyze_inbound(ev["src_ip"], ev["last_seen"], ev["dst_ip"],
                                   dst_port=ev.get("dst_port"),
                                   src_port=ev.get("src_port"),
                                   report_path=str(path), risk_score=ev.get("risk_score"),
                                   category=ev.get("category"), kind=kind, **fixed_options)
        receipt.update(kind=kind, report_path=evidence["report_path"],
                       note="校内横向" if kind == "lateral" else "")
        # 标这一对「攻击者→这台资产」，再加上本次被合并的扩散目标。
        # 扩散目标里如果自己命中了高危手法（挖矿/隧道/后门），analyze_inbound 会把它
        # 排除在 merged 之外——那些必须单独出报告，不能跟着一起标掉。
        pairs = [(ev["src_ip"], ev["dst_ip"])]
        for dst in evidence.get("spread_merged") or []:
            pairs.append((ev["src_ip"], dst))
        receipt["pairs"] = pairs
        receipt["pairs_window"] = tuple(evidence.get("window") or ())
        if len(pairs) > 1:
            receipt["note"] = "；".join(filter(None, [
                receipt["note"],
                f"扩散合并 {len(pairs) - 1} 个目标",
            ]))
        return receipt

    # OUTBOUND
    # 优先用 identity_port：它是聚合时按端口拆出来的真实 NAT 端口。
    # 老数据没有这个字段，退回 any(SrcPort)（可能不准，但比没有强）。
    fixed_options = {"direct_only": True} if fixed_asset is not None else {}
    forward = job.get("forward_nat")
    ident = (forward.identity_for(ev) if forward is not None else None) or utils.resolve_identity(
        ev["src_ip"], ev.get("identity_port") or ev["src_port"],
        parse_ts(ev["last_seen"]) - timedelta(hours=config.WINDOW_HOURS),
        parse_ts(ev["last_seen"]) + timedelta(hours=config.WINDOW_HOURS),
        at=ev["last_seen"],
        # 目的地址是 NAT 五元组的一部分：同一个出口端口在半小时内会被几十个人
        # 用过，只按端口匹配必然歧义。带上它，只在原本"多个候选"时才用来收敛。
        dest_ip=ev.get("dst_ip") or None,
        force_nat=ev.get("identity_mode") == "nat",
        **fixed_options,
    )
    username = (ident.get("identity") or {}).get("username")

    # "N/A" 是认证日志里的占位符，不是账号：访客网、不做个人认证的网段一律写它
    # （既有 4 千多个地址都是这个值）。拿它当账号会把几百台毫不相干的设备并进
    # 一份"账号报告"——实测那份 918 KB、覆盖上百个 IP——认领核对也必然对不上，
    # 因为它根本不是一个"人"。这类事件没有账号，走下面的设备侧分支（MAC/AP）。
    if (username or "").strip().upper() in ("N/A", "N\\A", "NONE", "NULL", "-"):
        username = None

    if username:
        if (forward is not None and ident.get("outcome") == "attributed" and not ident.get("time_uncertain")
                and not ident.get("direct") and ident.get("cgnat_ip")):
            forward.offer(username, ev, gateway_account=ident.get("iwan_account") == username)
            receipt["forward_account"] = username
        memo = account_memo_get(username, ev["alert_date"])
        if not ev.get("tracked") and memo and memo.get("report_path") and not memo.get("whole_ip"):
            return _merge_into_account(ev, username, memo, receipt, ident.get("cgnat_ip"))

        can_defer = (ev.get("tracked") and not ev.get("supplement_released")
                     and ident.get("outcome") == "attributed" and not ident.get("time_uncertain")
                     and not (ident.get("identity") or {}).get("ambiguous_accounts"))
        with _account_report_slot(username, ev["alert_date"], defer=can_defer) as acquired:
            if not acquired:
                receipt.update(kind="deferred", account=username, note="已登记批后补充")
                return receipt
            memo = account_memo_get(username, ev["alert_date"])
            if not ev.get("tracked") and memo and memo.get("report_path") and not memo.get("whole_ip"):
                return _merge_into_account(ev, username, memo, receipt, ident.get("cgnat_ip"))

            # 账号名会进文件名，必须先把路径分隔符换掉：
            # 认证库里有字面量 "N/A" 这种账号，直接拼会写出 outbound_N/A_xxx.md
            # 这种"多一层目录"的怪路径（那个 918 KB 的报告就是这么来的）。
            safe_user = (username or "unknown").replace("/", "_").replace("\\", "_")
            path = utils.ensure_dir(report_dir / "outbound") / f"outbound_{safe_user}_{stamp}.md"
            evidence = analyze_outbound(username, ev["last_seen"], report_path=str(path),
                                        risk_score=ev.get("risk_score"),
                                        identity=ident.get("identity"),
                                        category=ev.get("category"),
                                        known_cgnat_ip=ident.get("cgnat_ip"),
                                        probe_ip=ev["src_ip"],
                                        probe_port=ev.get("identity_port") or ev["src_port"],
                                        direct_hit=bool(ident.get("direct")),
                                        nat_offset_sec=ident.get("nat_offset_sec"),
                                        iwan_account=ident.get("iwan_account"),
                                        ambiguous=ident.get("ambiguous_candidates"),
                                        chain=ident.get("chain"))
            receipt.update(kind="outbound", report_path=evidence["report_path"],
                           note=f"账号 {username}")
            # 出向报告覆盖 ±WINDOW_HOURS，但"覆盖"只能按 (公网出口, NAT端口) 认领：
            # 公网出口是多个账号共用的，按 IP 标会把别人的事件一起吃掉。
            #
            # 例外：固定 IP 用户（认证库里账号名就是 IP 的那种）本来就不经过 CGNAT，
            # nat_ports 天然为空。这种账号和 IP 是一一对应的，覆盖范围就是"这个 IP 在这段时间"，
            # 否则它的同一条事件永远不会被认领，每轮都会重复出一份一模一样的报告。
            static_ip = bool(evidence.get("static_ip"))
            receipt["covered"] = {
                "src_ip": ev["src_ip"],
                "t0": fmt(parse_ts(ev["last_seen"]) - timedelta(hours=config.WINDOW_HOURS)),
                "t1": fmt(parse_ts(ev["last_seen"]) + timedelta(hours=config.WINDOW_HOURS)),
                "ports": {} if static_ip else (evidence.get("nat_ports") or {}),
                "whole_ip": static_ip,
                # 认领其他事件时要按 (出口, 端口, 目的, 时刻) 逐条核，
                # 核的依据是"这个账号的内网地址当时的映射"——所以要带上它的地址。
                # 内网地址 + 它属于这个账号的时段：地址会回收，只写地址会把
                # "后来归了别人"的那段流量一起算给这个账号。
                "account": username,
                # 直连但非独占的地址：只认领本人在这台地址上的在线时段。
                # 这类地址（实测 222.195.91.152 一天换 16 个账号）既不能按整 IP
                # 认领，也不能不认领——不认领会让同账号的事件被反复重新分析。
                "spans": evidence.get("claim_spans") or [],
                "spans_ip": evidence.get("claim_spans_ip"),
                "lives": [] if static_ip else [
                    {"ip": x["ip"], "start": x["start"], "end": x["end"]}
                    for x in (evidence.get("_lives") or [])
                ],
            }
            if static_ip:
                receipt["note"] = f"{receipt['note']}（固定 IP，按 IP 覆盖）"
            # 登记「这个账号当日已有报告」：后面同账号的告警直接并进来，不再重跑全流程。
            account_memo_register(username, ev["alert_date"], evidence["report_path"],
                                  receipt["covered"]["t0"], receipt["covered"]["t1"],
                                  receipt["covered"]["ports"], whole_ip=static_ip)
            receipt["account"] = username
            receipt["account_report"] = {
                "report_path": evidence["report_path"],
                "t0": receipt["covered"]["t0"], "t1": receipt["covered"]["t1"],
                "ports": receipt["covered"]["ports"],
            }
            return receipt

    if ev.get("tracked"):
        carrier = {"stable": False, "nat": True}.get(ev.get("identity_mode"))
    else:
        carrier = utils.appears_as_nat_carrier(
            ev["src_ip"],
            parse_ts(ev["last_seen"]) - timedelta(hours=24),
            parse_ts(ev["last_seen"]) + timedelta(hours=24),
        )
    # 配置里的出口段是硬事实，优先于流表查询：窗口内没有流记录只说明这期间
    # 没人上网。出口池里一个 IP 背后是几十上百人，误判成"独立服务器"会把
    # 同出口下别人的事件一起按源聚合标掉。访客池一样：固定 IP 背后几十台设备。
    # 注意顺序：八类清单里有逐地址判定的（第 1/2/3 类）会否决网段常量——
    # 222.195.81.0/24 常量当整段是中间层，但 .220 以后是真实有线设备。
    if not ev.get("tracked") and utils.is_shared_nat(ev["src_ip"], ev.get("last_seen")):
        carrier = True
    peers = totals = None
    # 只有确认是"独立服务器"才按源聚合。carrier 为 None（判定查询失败）时不能当服务器，
    # 否则同一出口下别人的事件会被一并标掉。
    if carrier is False:
        scope_clause = " AND tracked=1 AND identity_scope=?" if ev.get("tracked") else ""
        scope_params = (ev["identity_scope"],) if ev.get("tracked") else ()
        ro = connect_readonly()
        try:
            peers = ro.execute(
                f"""SELECT dst_ip, dst_port, attack_name, sum(event_count) AS c,
                          min(first_seen), max(last_seen)
                   FROM daily_events
                   WHERE alert_date = ? AND src_ip = ? AND direction = 'OUTBOUND'{scope_clause}
                   GROUP BY dst_ip, dst_port, attack_name
                   ORDER BY c DESC LIMIT 20""",
                (ev["alert_date"], ev["src_ip"], *scope_params),
            ).fetchall()
            agg = ro.execute(
                f"""SELECT count(DISTINCT dst_ip),
                          count(DISTINCT dst_ip || '|' || dst_port || '|' || attack_name)
                   FROM daily_events
                   WHERE alert_date = ? AND src_ip = ? AND direction = 'OUTBOUND'{scope_clause}""",
                (ev["alert_date"], ev["src_ip"], *scope_params),
            ).fetchone()
            totals = {"dests": agg[0] or 0, "kinds": agg[1] or 0}
        finally:
            ro.close()

    # 固定主机（确认不是 NAT 出口）且设备侧已经定位到 MAC/端口：这不是"查不到人"，
    # 而是"查到了机器，而这台机器本来就不登录"。单列一类，别和真正的未归属混在一起。
    if fixed_asset is None:
        device = _device_section(ev, ident, carrier=carrier)
    else:
        device = _device_section(ev, ident, carrier=carrier, fixed_asset=fixed_asset)
    # 八类清单是"这个地址背后有没有人"的唯一逐地址依据。没走到穷尽那一步时
    # 它不参与改判（前面的档位有更硬的证据），所以这里只是取出来备用。
    prior = utils.ip_prior(ev["src_ip"])
    kind, reason = classify_unresolved(ident, device, carrier, prior)
    path = utils.ensure_dir(report_dir / kind) / f"{kind}_{ev['src_ip']}_{stamp}.md"
    _write_unresolved(
        ev, ident.get("chain", []), path, carrier, peers, totals,
        device=device, kind=kind, reason=reason,
    )
    receipt.update(
        kind=kind,
        report_path=str(path),
        note=("已定位到设备，无账号" if kind == "device_only"
              else "候选不唯一，未判定" if kind == "unresolved"
              else "数据源已穷尽"),
    )
    if carrier is False:
        receipt["dedupe_src"] = True
    elif int(ev.get("risk_score") or 0) >= config.HANDOFF_SCORE:
        if carrier:
            handoff_reason = ("NAT 端口映射已老化，端口对不上任何账号；需要人工结合交换机端口表与上下线记录确认")
        else:
            handoff_reason = ("无法判定该地址是否为 NAT 出口（判定查询失败），不能自动归并到某个出口，"
                              "需要人工确认后再决定是否合并")
        receipt["handoff"] = f"高分事件（{ev.get('risk_score')} 分）但{handoff_reason}"
    return receipt


# --------------------------------------------------------------------------
# 主流程
# --------------------------------------------------------------------------
def run(alert_date: str | None = None, limit: int | None = None, dry_run: bool = False,
        concurrency: int | None = None,
        categories: list[str] | None = None,
        out_dir: str | None = None,
        only: list[str] | None = None,
        severities: list[str] | None = None, *, queued_only: bool = False,
        snapshot_path: str | None = None) -> dict[str, Any]:
    limit = limit if limit is not None else config.MAX_EVENTS_PER_RUN
    concurrency = concurrency or config.WORKER_CONCURRENCY
    now = datetime.now()
    if alert_date is None:
        alert_date = (now - timedelta(days=1)).strftime("%Y-%m-%d")
    day = parse_ts(alert_date + " 00:00:00")
    d0, d1 = fmt(day), fmt(day + timedelta(days=1))
    run_id = f"{alert_date}_{now:%Y%m%d_%H%M%S}"

    # 报告目录可以单独指定（--out）：试跑一次不想和正式产物混在一起时用。
    # 正式连续按天运行时（REPORT_PARTITION_BY_DATE=True），自动落入 behavior_report/YYYY-MM-DD/<kind>/，
    # 避免连续运行数月后单个目录下堆积数十万份文件并相互覆盖当日认领清单。
    base_report_dir = Path(out_dir or config.REPORT_DIR)
    use_partition = bool(getattr(config, "REPORT_PARTITION_BY_DATE", False)) and (out_dir is None)
    if use_partition and base_report_dir.name != alert_date:
        report_dir = utils.ensure_dir(base_report_dir / alert_date).resolve()
    else:
        report_dir = utils.ensure_dir(base_report_dir).resolve()
    conn = connect_state(":memory:" if dry_run else None)
    summary: dict[str, Any] = {"run_id": run_id, "date": alert_date, "limit": limit,
                               "dry_run": dry_run, "concurrency": concurrency,
                               "categories": categories or [],
                                "severities": severities or [],
                                "report_dir": str(report_dir)}

    started = time.time()
    recovered = watchdog_scan(conn)
    if recovered["requeued"] or recovered["handed_off"]:
        utils.log(f"[*] Watchdog 回收：重新排队 {recovered['requeued']} 条，转人工 {recovered['handed_off']} 条")
    summary["recovered"] = recovered

    dims = {"src": set(), "dst": set(), "triple": set()} if queued_only else frequency_sets(d0, d1)
    for name, value in (("dim_a", len(dims["src"])), ("dim_b", len(dims["dst"])),
                        ("dim_c", len(dims["triple"]))):
        metric(conn, run_id, "denoise", name, value)
    summary.update(dim_a=len(dims["src"]), dim_b=len(dims["dst"]), dim_c=len(dims["triple"]))
    utils.log(f"[*] 频次维度：单源多目标 {len(dims['src'])} / 多源单目标 {len(dims['dst'])} / "
              f"高频三元组 {len(dims['triple'])}")

    try:
        events = [] if queued_only else score_events(pull_events(d0, d1), dims)
    except aggregation.PullIncomplete as exc:
        summary.update(events=0, aborted="告警取数失败", pull_error=str(exc),
                       remaining=conn.execute("SELECT count(*) FROM daily_events WHERE alert_date=? AND state='pending'",
                                              (alert_date,)).fetchone()[0])
        utils.log(f"[!] {exc}，保留待处理队列")
        conn.close()
        return summary
    metric(conn, run_id, "denoise", "events", len(events))
    summary["events"] = len(events)
    if queued_only:
        utils.log(f"[*] 使用 {alert_date} 的本地已聚合队列")
    else:
        utils.log(f"[*] 降噪后事件：{len(events)} 条（耗时 {time.time() - started:.1f}s）")

    if dry_run:
        pool = events
        if categories:
            pool = [e for e in pool if e.get("category") in categories]
        if severities:
            pool = [e for e in pool if str(e.get("severity") or "").upper() in severities]
        summary["candidates"] = len(pool)
        summary["top"] = [
            {k: ev[k] for k in ("risk_score", "risk_reasons", "src_ip", "identity_port", "dst_ip",
                                "dst_port", "attack_name", "direction", "event_count", "last_seen",
                                "category")}
            for ev in pool[:limit]
        ]
        conn.close()
        return summary

    if not queued_only:
        store_events(conn, events)
    resumed = _load_account_reports(conn, alert_date)
    if resumed:
        utils.log(f"[*] 已出过报告的账号 {resumed} 个：当日后续告警只做轻量归属，不重跑全流程")

    worker_id = f"w{uuid.uuid4().hex[:6]}"
    supplement_scope = {"only": only, "categories": categories, "severities": severities}
    supplement_metrics = Counter(report_supplements.flush(conn, alert_date, fmt(datetime.now()), **supplement_scope))
    snapshot_metrics = {}
    if snapshot_path:
        try:
            preview = [] if Path(snapshot_path).is_file() else claim(
                conn, alert_date, limit, worker_id, categories, only, severities,
                require_members=True, reserve=False,
            )
            alerts = (alert for ev in preview
                      if ev["direction"] == "OUTBOUND" and ev["identity_mode"] == "nat"
                      for alert in aggregation.pending_members(conn, ev["fingerprint"]))
            snapshot_metrics = evidence_snapshot.prepare(snapshot_path, alert_date, alerts)
        except Exception:
            conn.close()
            raise
        utils.log(f"[*] 证据快照就绪（建库 {snapshot_metrics['snapshot_build_seconds']} 秒）")
    jobs = [{"event": ev, "kind": route(ev), "report_dir": str(report_dir)}
            for ev in claim(conn, alert_date, limit, worker_id, categories, only, severities, require_members=True)]
    fixed_assets = prepare_fixed_assets(jobs, aggregation.load_roles(config.BASE_DIR))
    leftover = conn.execute(
        "SELECT count(*) FROM daily_events WHERE alert_date = ? AND state = 'pending'", (alert_date,)
    ).fetchone()[0]
    utils.log(f"[*] 分诊 {len(jobs)} 条任务（并发 {concurrency}，队列待处理 {leftover} 条）")

    receipts: list[dict[str, Any]] = []
    forward_reports = []
    timed_out = 0
    # 中途熔断：一批里连续几条都因为"连不上数据源"失败，说明库已经挂了。
    # 这时候剩下的几百条只会产出一堆空报告（而且每条都要跑几十秒），
    # 不如立刻停下，把没跑的任务留在队列里。
    streak = 0
    forward = ForwardNatSearch(config.STATE_DB, worker_id, scoped=bool(only or categories or severities),
                               enabled=bool(jobs) and config.NAT_FORWARD_ENABLED)
    if jobs:
        budget = max(config.TASK_TIMEOUT, int(len(jobs) / max(concurrency, 1) * config.TASK_TIMEOUT))
        for job in jobs:
            if (config.NAT_FORWARD_ENABLED and job["kind"] == "outbound"
                    and job["event"]["identity_mode"] in ("nat", "unknown")):
                job["forward_nat"] = forward
        with (evidence_snapshot.open_snapshot(snapshot_path, alert_date) as snapshot,
              forward, futures.ThreadPoolExecutor(max_workers=concurrency) as pool):
            future_map = {pool.submit(copy_context().run, run_job, job): job for job in jobs}
            try:
                for fut in futures.as_completed(future_map, timeout=budget):
                    ev = future_map[fut]["event"]
                    try:
                        receipt = fut.result()
                    except Exception as exc:  # noqa: BLE001 - 单个 worker 失败不影响整批
                        receipt = {"fingerprint": ev["fingerprint"], "kind": "error",
                                   "error": f"{type(exc).__name__}: {exc}"}
                    receipts.append(receipt)
                    marked = settle(conn, ev, receipt)
                    if marked < 0:
                        continue
                    if receipt["kind"] == "deferred":
                        supplement_metrics["supplements_registered"] += 1
                        continue
                    if receipt.get("forward_account") and receipt.get("report_path"):
                        forward_reports.append((ev, receipt))
                        marked += settle_forward(conn, ev, receipt, forward)
                    if receipt.get("account_report"):
                        save_account_report(conn, receipt.get("account"), alert_date,
                                            receipt["account_report"],
                                            merged=receipt.get("kind") == "related")
                    if receipt.get("error"):
                        utils.log(f"    [!] {ev['src_ip']} → {ev['dst_ip']} 失败: "
                                  f"{str(receipt['error'])[:100]}")
                        streak = streak + 1 if _looks_like_outage(receipt["error"]) else 0
                        if streak >= config.ABORT_AFTER_CONSECUTIVE_ERRORS:
                            utils.log("")
                            utils.log(f"[×] 连续 {streak} 条任务因为数据源不可用而失败，判定为数据源中断。")
                            utils.log("    立即停止本批：剩余任务保留在队列里，不会产出空报告。")
                            utils.log("    数据源恢复后重新运行即可，已经出报告的不会重复分析。")
                            summary["aborted"] = "数据源中断"
                            for f in future_map:
                                f.cancel()
                            # 没来得及跑的任务还带着租约，这里立刻释放，
                            # 否则要等租约过期（默认几分钟）才会被 Watchdog 捞回来。
                            finished = {r.get("fingerprint") for r in receipts}
                            waiting = [job["event"]["fingerprint"] for job in jobs
                                       if job["event"]["fingerprint"] not in finished]
                            if waiting:
                                conn.executemany(
                                    """UPDATE daily_events SET state = 'pending',
                                       lease_until = NULL, worker = NULL
                                       WHERE fingerprint = ? AND state = 'running'""",
                                    [(fp,) for fp in waiting],
                                )
                                conn.commit()
                                utils.log(f"    已把 {len(waiting)} 条未开始的任务放回队列。")
                            break
                        continue
                    streak = 0
                    name = Path(receipt["report_path"]).name if receipt.get("report_path") else "-"
                    utils.log(f"    [√] {ev['direction']:<8} {ev['src_ip']} → "
                              f"{ev['dst_ip']}:{ev['dst_port']} | {receipt['kind']} | {name}")
                    if receipt.get("handoff"):
                        utils.log(f"        [→] 转人工：{receipt['handoff'][:80]}")
                    if marked:
                        utils.log(f"        [→] 本次凭报告明细结算 {marked} 次原始告警")
                    if int(ev.get("risk_score") or 0) >= 50:
                        conn.execute(
                            """INSERT OR REPLACE INTO high_value_history
                               (fingerprint, subject, reason, score, report_path, created_at)
                               VALUES (?,?,?,?,?,?)""",
                            (ev["fingerprint"], ev["src_ip"], ev.get("risk_reasons", ""),
                             ev.get("risk_score", 0), receipt.get("report_path"), fmt(datetime.now())),
                        )
                        conn.commit()
            except futures.TimeoutError:
                timed_out = sum(1 for f in future_map if not f.done())
                utils.log(f"[!] 批次超出总预算 {budget}s，{timed_out} 条交给 Watchdog 回收")

        for event, receipt in forward_reports:
            settle_forward(conn, event, receipt, forward)
        if snapshot is not None:
            snapshot_metrics.update(snapshot.metrics)
    supplement_metrics.update(report_supplements.flush(
        conn, alert_date, fmt(datetime.now()), worker_id=worker_id,
        reports=((r.get("account"), r.get("report_path")) for r in receipts if r.get("kind") == "outbound"),
        **supplement_scope,
    ))
    if any(supplement_metrics.values()):
        utils.log(f"[*] 批后补充：登记 {supplement_metrics['supplements_registered']} 组，"
                  f"核验结算 {supplement_metrics['supplements_covered_alerts']} 次，"
                  f"追加 {supplement_metrics['supplements_appended']} 组，"
                  f"交回独立取证 {supplement_metrics['supplements_released']} 组")

    elapsed = time.time() - started
    left = conn.execute(
        "SELECT count(*) FROM daily_events WHERE alert_date = ? AND state = 'pending'", (alert_date,)
    ).fetchone()[0]
    handoff = conn.execute(
        "SELECT count(*) FROM daily_events WHERE alert_date = ? AND state = 'needs_human'", (alert_date,)
    ).fetchone()[0]
    for name, value in (("processed", len(receipts)), ("pending", left),
                        ("needs_human", handoff), ("timed_out", timed_out)):
        metric(conn, run_id, "dispatch", name, value)
    fixed_metrics = {
        "fixed_asset_events": sum("fixed_asset" in job for job in jobs),
        "fixed_asset_scopes": len(fixed_assets),
        "fixed_asset_trace_calls": sum(asset.lookups for asset in fixed_assets),
        "fixed_asset_trace_reuses": sum(asset.reuses for asset in fixed_assets),
    }
    c_stats = utils.cache_stats()
    fixed_metrics.update(forward.metrics())
    fixed_metrics.update(snapshot_metrics)
    fixed_metrics.update(supplement_metrics)
    fixed_metrics.update(
        memo_hits=c_stats["hits"],
        memo_misses=c_stats["misses"],
        memo_dedup_waits=c_stats["dedup_waits"],
    )
    if c_stats["hits"] or c_stats["dedup_waits"]:
        utils.log(
            f"[*] 批内查询缓存：命中 {c_stats['hits']} 次 / 并发合并 {c_stats['dedup_waits']} 次 / 实际穿透 {c_stats['misses']} 次"
        )
    for name, value in fixed_metrics.items():
        metric(conn, run_id, "dispatch", name, value)
    metric(conn, run_id, "dispatch", "elapsed_sec", elapsed)
    summary.update(processed=len(receipts), remaining=left, needs_human=handoff,
                   timed_out=timed_out, elapsed_sec=round(elapsed, 1),
                   reports=[r.get("report_path") for r in receipts if r.get("report_path")], **fixed_metrics)
    conn.close()
    return summary


def list_handoffs(alert_date: str | None = None) -> list[dict[str, Any]]:
    conn = connect_state()
    sql = """SELECT h.*, e.attack_name, e.dst_ip, e.dst_port, e.direction
             FROM handoffs h LEFT JOIN daily_events e ON e.fingerprint = h.fingerprint
             WHERE h.resolved = 0"""
    args: tuple = ()
    if alert_date:
        sql += " AND h.alert_date = ?"
        args = (alert_date,)
    rows = [dict(r) for r in conn.execute(sql + " ORDER BY h.score DESC", args).fetchall()]
    conn.close()
    return rows


def _looks_like_outage(error: Any) -> bool:
    """判断一条失败是不是"数据源连不上"，而不是"这条数据有问题"。

    只有整片失败才该熔断。单条查询语法错、某个字段为空，都不算数据源中断。
    """
    text = str(error or "").lower()
    marks = (
        "connection refused", "connection reset", "timed out", "timeout",
        "can't connect", "cannot connect", "max retries", "name or service",
        "no route to host", "broken pipe", "连接失败", "请求失败",
        "httperror", "http 502", "http 503", "http 404",
        "2003 - can't connect", "2013 - lost connection",
    )
    return any(m in text for m in marks)


def preflight() -> list[tuple[str, bool, str]]:
    """跑之前先确认数据源活着。

    数据源挂了还继续跑，结果是：事件照聚合、报告照生成，但里面全是"未命中""无记录"，
    看起来像分析完了，其实什么都没查到。这种残缺报告比不跑更危险——
    人看了会以为"这台资产没问题"。所以宁可在这里直接退出。

    返回 [(数据源, 是否必须, 失败原因)]，只列失败的。
    """
    failures: list[tuple[str, bool, str]] = []

    # 日志库：没有它就没有告警，整件事无从谈起
    try:
        utils.ch("SELECT 1", timeout=8)
    except utils.CHError as exc:
        failures.append(("日志库 ClickHouse", True, str(exc)[:160]))

    # 认证库：没有它就查不到"谁在用这个 IP"，报告只剩一堆 IP
    try:
        with utils.maria() as cur:
            cur.execute("SELECT 1")
            cur.fetchone()
    except Exception as exc:  # noqa: BLE001 - maria() 已在内部记过错误，这里只看结果
        failures.append(("认证库 MariaDB", True, f"{type(exc).__name__}: {exc}"[:160]))

    # 设备库：只是补充证据（服务器定位），挂了可以照常出报告
    if config.DEVICE_DB:
        try:
            utils.ch2("SELECT 1", timeout=5)
        except utils.CHError as exc:
            failures.append(("设备库 ClickHouse(netdev)", False, str(exc)[:160]))

    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="攻击溯源主控（Router / Worker / Watchdog）")
    parser.add_argument("--date", help="告警日期 YYYY-MM-DD，默认昨天")
    parser.add_argument("--limit", type=int, default=config.MAX_EVENTS_PER_RUN)
    parser.add_argument("--concurrency", type=int, default=config.WORKER_CONCURRENCY,
                        help="并发 worker 数")
    parser.add_argument("--dry-run", action="store_true", help="只降噪打分，不写库、不分析")
    parser.add_argument("--queued-only", action="store_true", help="处理本地已有的当日聚合队列，直接进入取证")
    parser.add_argument("--evidence-snapshot", metavar="文件",
                        help="读本地 DuckDB 证据快照；文件不存在时按本批待查 NAT 告警构建")
    parser.add_argument("--watchdog", action="store_true", help="只做僵尸任务回收，不分析")
    parser.add_argument("--handoff", action="store_true", help="列出待人工处理的任务")
    parser.add_argument("--skip-preflight", action="store_true",
                        help="跳过数据源探活（明知某个库在维护时用）")
    parser.add_argument("--category", metavar="类别",
                        help="只跑指定类别，逗号分隔：intrusion / misuse / other，"
                             "例如 --category misuse 只看违规外联")
    parser.add_argument("--severity", metavar="等级",
                        help="只跑指定等级，逗号分隔：high,critical / critical / medium,low")
    parser.add_argument("--only-file", metavar="文件",
                        help="只跑文件里列出的指纹（每行一个），用于重跑指定批次")
    parser.add_argument("--out", metavar="目录",
                        help="这次生成的报告放到哪个目录（默认 behavior_report）")
    parser.add_argument("--until-done", action="store_true",
                        help="反复跑到这个日期没有待处理事件为止（默认每轮跑完自动复核认领）")
    parser.add_argument("--isolate", metavar="目录",
                        help="隔离实验：把状态库复制到该目录、清空账号报告登记，"
                             "报告也写到该目录下，不碰正式库和正式报告")
    parser.add_argument("--verify-claims", action="store_true",
                        help="跑完复核一遍认领（不成立当场退回队列）")
    parser.add_argument("--skip-verify-claims", action="store_true",
                        help="跑完不自动复核认领（默认 --until-done 会复核并退回错的）")
    parser.add_argument("--backfill-accounts", action="store_true",
                        help="把已有出向报告登记进 account_reports（改口径后接着跑，"
                             "不会为老账号再出一份重复报告）")
    parser.add_argument("--partition-by-date", action="store_true",
                        help="按告警日期子目录 behavior_report/YYYY-MM-DD/<类别>/ 归档报告")
    parser.add_argument("--flat-output", action="store_true",
                        help="禁用按日期子目录归档，直接写入根报告目录/<类别>/")
    parser.add_argument("--max-minutes", type=int, default=None,
                        help="覆盖 --until-done 的最大运行时长（分钟）")
    parser.add_argument("--no-graph", action="store_true",
                        help="本次运行禁用溯源图渲染")
    parser.add_argument("--graph-min-score", type=int, default=None,
                        help="覆盖生成溯源图的最低风险分阈值")
    args = parser.parse_args(argv)

    if args.partition_by_date:
        config.REPORT_PARTITION_BY_DATE = True
    elif args.flat_output:
        config.REPORT_PARTITION_BY_DATE = False
    if args.max_minutes is not None and args.max_minutes > 0:
        config.UNTIL_DONE_MAX_MINUTES = int(args.max_minutes)
    if args.no_graph:
        config.GRAPH_ENABLED = False
    if args.graph_min_score is not None and args.graph_min_score >= 0:
        config.GRAPH_MIN_SCORE = int(args.graph_min_score)

    categories: list[str] | None = None
    if args.category:
        wanted = [c.strip().lower() for c in args.category.split(",") if c.strip()]
        unknown = [c for c in wanted if c not in config.CATEGORY_LABELS]
        if unknown:
            print(f"[×] 未知类别：{','.join(unknown)}；可选 "
                  f"{'/'.join(config.CATEGORY_LABELS)}")
            return 2
        categories = wanted

    severities: list[str] | None = None
    if args.severity:
        wanted_sev = [x.strip().upper() for x in args.severity.split(",") if x.strip()]
        unknown_sev = [x for x in wanted_sev if x not in config.SEVERITY_SORT_WEIGHT]
        if unknown_sev:
            print(f"[×] 未知等级：{','.join(unknown_sev)}；可选 "
                  f"{'/'.join(config.SEVERITY_SORT_WEIGHT)}")
            return 2
        severities = wanted_sev
        print(f"[i] 只跑等级：{','.join(severities)}")

    # 隔离实验：状态库和报告目录都搬进指定目录，正式库一份都不动。
    # 为什么要清 account_reports：不清的话"同账号只出一份报告"会把告警并回
    # 正式目录里的老报告，实验目录里就只剩半份东西，事后没法对照。
    if args.isolate:
        iso = Path(args.isolate)
        iso.mkdir(parents=True, exist_ok=True)
        target_db = iso / "state.db"
        if not target_db.exists():
            src = Path(config.STATE_DB)
            if not src.exists():
                print(f"[×] 找不到正式状态库：{src}")
                return 2
            shutil.copy2(src, target_db)
        conn = sqlite3.connect(target_db)
        cleared = conn.execute("DELETE FROM account_reports").rowcount
        conn.commit()
        conn.close()
        config.STATE_DB = str(target_db)
        args.out = args.out or str(iso / "behavior_report")
        print(f"[i] 隔离实验：状态库 {target_db}（清掉 {cleared} 条账号报告登记），"
              f"报告目录 {args.out}")

    if args.handoff:
        rows = list_handoffs(args.date)
        if not rows:
            print("[i] 没有待人工处理的任务")
            return 0
        print(f"{'分数':>4}  {'日期':<12} {'主体':<16} 原因")
        for r in rows:
            print(f"{r['score']:>4}  {r['alert_date']:<12} {str(r['subject']):<16} {r['reason']}")
        return 0

    if args.watchdog:
        conn = connect_state()
        stats = watchdog_scan(conn)
        conn.close()
        print(f"[√] Watchdog：重新排队 {stats['requeued']} 条，转人工 {stats['handed_off']} 条")
        return 0

    if args.backfill_accounts:
        conn = connect_state()
        stats = backfill_account_reports(conn, args.date, args.out or config.REPORT_DIR)
        conn.close()
        print(f"[√] 登记已有报告：扫描 {stats['scanned']} 份，账号 {stats['accounts']} 个，"
              f"另有 {stats['duplicates']} 份是同账号的重复报告（只保留最早那份作为合并目标）")
        return 0

    if not args.skip_preflight:
        problems = preflight()
        fatal = [p for p in problems if p[1]]
        for name, required, detail in problems:
            if required:
                utils.log(f"[×] 数据源不可用：{name} —— {detail}")
            else:
                utils.log(f"[!] 补充数据源不可用：{name} —— {detail}（报告会标注「设备侧未命中」）")
        if fatal:
            utils.log("")
            utils.log(f"[×] {len(fatal)} 个必需数据源连不上，本次不启动。")
            utils.log("    这种情况下跑出来的报告是空的，容易让人误以为「查过了没问题」。")
            utils.log("    确认数据库恢复后重跑；若已知某库在维护、仍要跑，加 --skip-preflight。")
            return 2
        if problems:
            utils.log("[i] 必需数据源正常，继续。（补充数据源缺失部分会在报告里标注）")
        else:
            utils.log("[√] 数据源探活通过")

    only: list[str] | None = None
    if args.only_file:
        path = Path(args.only_file)
        if not path.exists():
            print(f"[×] 文件不存在：{path}")
            return 2
        only = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        print(f"[i] 只跑指定批次：{len(only)} 条指纹")

    day = args.date or (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d")

    def _pending() -> int:
        """范围内还剩多少条待处理。给了 --only-file 就只数那批。"""
        conn = connect_state()
        try:
            where = "alert_date = ? AND state = 'pending'"
            params: list[Any] = [day]
            if only:
                where += f" AND fingerprint IN ({','.join('?' for _ in only)})"
                params.extend(only)
            if severities:
                where += f" AND upper(coalesce(severity, '')) IN ({','.join('?' for _ in severities)})"
                params.extend(severities)
            return conn.execute(
                f"SELECT count(*) FROM daily_events WHERE {where}", params
            ).fetchone()[0]
        finally:
            conn.close()

    if args.queued_only and args.dry_run:
        parser.error("--queued-only 和 --dry-run 不能同时使用")
    run_options = {"queued_only": True} if args.queued_only else {}
    if args.evidence_snapshot:
        run_options["snapshot_path"] = args.evidence_snapshot
    run_started = fmt(datetime.now())

    summary = run(args.date, args.limit, args.dry_run, args.concurrency, categories,
                  args.out, only, severities, **run_options)

    def _verify_claims() -> dict[str, Any]:
        """复核这一轮产生的认领，不成立的退回队列。"""
        utils.log("")
        utils.log("[*] 复核认领：逐条重算归属（时刻级）")
        base_out = Path(args.out or config.REPORT_DIR)
        if args.out is None and getattr(config, "REPORT_PARTITION_BY_DATE", False) and base_out.name != day:
            day_out = utils.ensure_dir(base_out / day)
            ev_path = day_out / "认领清单.md"
            rep_scope = str(day_out)
        else:
            ev_path = base_out / f"认领清单_{day}.md"
            rep_scope = str(base_out)
        with evidence_snapshot.open_snapshot(args.evidence_snapshot, day):
            return claim_audit.audit_claims(
                db_path=config.STATE_DB,
                report_dir=rep_scope,
                evidence=str(ev_path),
                reset_bad=True,
                since=run_started,   # 只核这一轮产生的认领，历史认领不重算
            )

    if args.until_done and not args.dry_run:
        started = time.time()
        rounds = 0
        verify_rounds = 0
        stuck = 0
        while True:
            left = _pending()
            if left:
                rounds += 1
                utils.log("")
                utils.log(f"[*] 第 {rounds} 轮：还剩 {left} 条，继续")
                before = left
                summary = run(args.date, args.limit, False, args.concurrency, categories,
                              args.out, only, severities, **run_options)
                if _pending() >= before:
                    stuck += 1
                    if stuck >= 2:
                        utils.log("[×] 连续两轮没有进展，停下（数据源不稳或事件总被退回）")
                        break
                else:
                    stuck = 0
                if time.time() - started > config.UNTIL_DONE_MAX_MINUTES * 60:
                    utils.log("[×] 到达时长上限，停下")
                    break
                continue

            # 队列空了：复核认领。退回的事件要接着跑，不能让它们停在队列里等人来开命令。
            if args.skip_verify_claims:
                break
            stats = _verify_claims()
            utils.log(f"[√] 认领复核：{stats['checked']} 条，成立 {stats['ok']}，"
                      f"不成立 {stats['bad']}（退回 {stats['requeued']} 条，"
                      f"转人工 {stats['handed_off']} 条）")
            summary["claims"] = {k: stats[k] for k in ("checked", "ok", "bad", "requeued")}
            if not stats["requeued"]:
                break
            verify_rounds += 1
            if verify_rounds > config.VERIFY_ROUNDS_MAX:
                utils.log(f"[×] 复核退回已达 {config.VERIFY_ROUNDS_MAX} 轮，停下等人工")
                return 1
            if time.time() - started > config.UNTIL_DONE_MAX_MINUTES * 60:
                utils.log("[×] 到达时长上限，退回的事件留待下次")
                return 1
            utils.log(f"[*] 复核退回 {stats['requeued']} 条，自动再跑一轮")
        utils.log("")
        utils.log(f"[√] 跑到收敛：{rounds} 轮、复核 {verify_rounds} 轮，"
                  f"耗时 {time.time() - started:.0f}s，剩余 {_pending()} 条")

    utils.log("")
    utils.log(f"[√] run_id={summary['run_id']}")
    if args.dry_run:
        scope = ""
        if summary.get("categories"):
            scope = f"（只算 {','.join(config.CATEGORY_LABELS.get(c, c) for c in summary['categories'])}）"
        utils.log(f"[i] DRY-RUN：候选 {summary.get('candidates', summary.get('events', 0))} 条{scope}，"
                  f"展示前 {len(summary.get('top', []))} 条")
        for item in summary.get("top", []):
            # 源是 NAT 出口时端口就是人，必须显示出来，否则同一个出口的多条事件
            # 在列表里长得一模一样，看不出是不同的人。外部攻击者的源端口不算。
            src = item["src_ip"] + (f":{item['identity_port']}" if item.get("identity_port") else "")
            utils.log(
                f"    {item['risk_score']:>3} 分 | {item['risk_reasons']:<40} | "
                f"{src} → {item['dst_ip']}:{item['dst_port']} | "
                f"[{config.CATEGORY_LABELS.get(item.get('category'), '其他')}] "
                f"{item['attack_name'][:36]}"
            )
    else:
        utils.log(f"[√] 处理 {summary.get('processed', 0)} 条，待处理 {summary.get('remaining', 0)} 条，"
                  f"转人工 {summary.get('needs_human', 0)} 条，耗时 {summary.get('elapsed_sec', 0)}s")

    # 收尾复核：--verify-claims 单独使用时核一遍（--until-done 已在收敛循环里核过）。
    # 不核就打印 "ALL OK" 是假绿——check_marking 用窗口级口径，看不出端口回收导致的错认领。
    if (not args.dry_run and not args.skip_verify_claims
            and args.verify_claims and not args.until_done):
        stats = _verify_claims()
        utils.log(f"[√] 认领复核：{stats['checked']} 条，成立 {stats['ok']}，"
                  f"不成立 {stats['bad']}（退回 {stats['requeued']} 条，"
                  f"转人工 {stats['handed_off']} 条）")
        summary["claims"] = {k: stats[k] for k in ("checked", "ok", "bad", "requeued")}
        if stats["requeued"]:
            utils.log("[!] 有认领被退回：加 --until-done 会自动把它们重新分析")
            return 1
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())
