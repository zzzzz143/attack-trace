"""认领复核：按"出口 + 端口 + 目的 + 时刻"逐条重算被认领的事件。

为什么需要它
------------
`check_marking.py` 用的是**窗口级**标准：端口在报告声明的端口集合里、
时间落在 ±6 小时内，就算覆盖。但端口会回收——上午用过的端口，
下午可能已经是别人的。窗口级认领会把别人的告警静默吞掉。

这里的标准是**时刻级**：这条事件发生的那一刻，
`(出口, 端口, 目的IP, 目的端口)` 的映射是不是真的在这个账号的内网地址上，
而且那一刻这个内网地址只归这个账号（掉线未注销的会话会让两个账号同时"占着"
同一个地址，这种情况不认领）。

谁能用
------
- 命令行：`python tests/verify_claims_strict.py --help`
- 主流程：`main_orchestrator.main()` 收尾时自动调用（`--until-done` 默认开启），
  不通过的认领当场退回队列。
"""
from __future__ import annotations

import re
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from datetime import timedelta
from pathlib import Path
from typing import Any, Callable

import config
import utils

PARENT = re.compile(r"由 (\w+) 的分析窗口")
WORKERS = 8


def _one(row: dict[str, Any], account: str) -> tuple[bool, str, str]:
    """单独核一条：按同一套归因逻辑重算，看它还是不是这个账号的。

    为什么不拿报告声明的 cgnat_ips 直接比：报告只记录了它自己那条链路的地址，
    同一个账号一天可能换好几个内网地址（比如 100.64.169.55），
    只按报告里的地址查会把正确的认领判成"查无"。
    """
    try:
        at = utils.parse_ts(row["last_seen"])
        t0s = utils.fmt(at - timedelta(hours=6))
        t1s = utils.fmt(at + timedelta(hours=6))
        ident = utils.resolve_identity(
            row["src_ip"], port=int(row["src_port"]),
            t0=t0s, t1=t1s, at=utils.fmt(at), dest_ip=row["dst_ip"],
        )
    except Exception as exc:  # noqa: BLE001 - 查不动就说查不动，不装作通过
        return False, f"核对失败：{type(exc).__name__}", ""
    who = (ident.get("identity") or {}).get("username") or ident.get("username") or ""
    inner = str(ident.get("cgnat_ip") or "")
    ev = f"{who or '—'} @ {inner or '—'}"
    if not who:
        # 区分"这一刻谁都查不到"和"这个人当天确实用过这个地址，但中间断档了"。
        # 后者才是窗口型认领最容易犯的错：按 IP 认领 ±6 小时，把绑定过期之后
        # （或重新登录之前）的空档期事件也算了进来。实测 211.86.152.113 在
        # 18:46:57 绑定过期、19:03:15 才续上，18:57:58 那条事件就落在空档里。
        near = utils.identity_by_ip(row["src_ip"], t0s, t1s) or {}
        owner = near.get("username") or ""
        if owner and owner == account:
            return False, (
                f"告警时刻不在该账号的绑定区间内（当天 {owner} 确实用过这个地址，"
                f"但这一刻是断档）"), ev
        if owner:
            return False, f"同一地址在窗口内属于 {owner}", ev
        return False, "重算后归属不到任何人", ev
    if account and who != account:
        return False, f"归到了别人：{who}", ev
    return True, "归属一致", ev


def _account_of(report_path: str) -> str:
    """从出向报告文件名里取账号：outbound_<账号>_<日期>_<时分秒>[_<指纹>].md。

    指纹后缀是后加的（同名报告要能区分），早先的正则没吃掉它，于是账号被解析成
    "demo_short_account_20261111_181637_397e3918.md"，每条认领都被判成"归到了别人"——
    实测 200 条抽查里 200 条"不成立"，全是这一个 bug，`--reset-bad` 会把对的也退回去。
    这里按"从右边剥三段"取账号：日期、时分秒、可选指纹。
    """
    name = Path(report_path).name
    if name.startswith("outbound_"):
        name = name[len("outbound_"):]
    return re.sub(r"_\d{8}_\d{6}(_[0-9a-fA-F]{6,40})?\.md$", "", name)


def audit_claims(
    db_path: str,
    report_dir: str | None = None,
    evidence: str | None = None,
    reset_bad: bool = False,
    since: str | None = None,
    limit: int = 0,
    workers: int | None = None,
    log: Callable[[str], None] = print,
) -> dict[str, Any]:
    """核一遍所有被认领的出向事件，返回统计。

    report_dir  只核这个目录下报告产生的认领（做隔离实验时用）
    evidence    把逐条证据写成 Markdown（识别人、内网地址、结论）
    reset_bad   把不成立的认领退回待处理队列，下一轮重新分析
    since       只核这个时刻之后处理的认领
    """
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    sql = """SELECT fingerprint, alert_date, risk_score, src_ip, src_port, dst_ip,
                    dst_port, last_seen, note, report_path, processed_at
             FROM daily_events
             WHERE state = 'done' AND analysis_kind = 'related' AND direction = 'OUTBOUND'"""
    columns = {r[1] for r in conn.execute("PRAGMA table_info(daily_events)")}
    if "tracked" in columns:
        sql += " AND tracked = 0"
    params: list[Any] = []
    if since:
        sql += " AND processed_at >= ?"
        params.append(since)
    sql += " ORDER BY processed_at DESC"
    if limit:
        sql += f" LIMIT {int(limit)}"
    rows = conn.execute(sql, params).fetchall()

    # 合并型认领自带 report_path；窗口型靠 note 里的父指纹回查
    parent_report: dict[str, str] = {}
    jobs: list[tuple[dict[str, Any], str]] = []
    skipped = 0
    for r in rows:
        path = r["report_path"]
        if not path:
            m = PARENT.search(r["note"] or "")
            if m:
                if m.group(1) not in parent_report:
                    p = conn.execute(
                        "SELECT report_path FROM daily_events WHERE fingerprint LIKE ?",
                        (m.group(1) + "%",),
                    ).fetchone()
                    parent_report[m.group(1)] = (p["report_path"] if p else "") or ""
                path = parent_report[m.group(1)]
        if not path or (report_dir and report_dir not in path):
            skipped += 1
            continue
        row = dict(r)
        row["_report"] = Path(path).name
        jobs.append((row, _account_of(path)))

    log(f"待核 {len(jobs)} 条（{skipped} 条找不到归属报告，跳过），并发 {workers or WORKERS}")
    # 同一批被认领事件中常见同一 (出口IP, 源端口, 目的IP, 时刻, 账号) 命中多条不同签名或目的端口，
    # 按五维归因键合并去重后仅向线程池提交唯一归因任务，结合 utils.resolve_identity 批内缓存消除重复重算。
    unique_keys: dict[tuple[str, int, str, str, str], tuple[dict[str, Any], str]] = {}
    job_keys: list[tuple[dict[str, Any], tuple[str, int, str, str, str]]] = []
    for row, account in jobs:
        uk = (
            str(row.get("src_ip") or ""),
            int(row.get("src_port") or 0),
            str(row.get("dst_ip") or ""),
            str(row.get("last_seen") or ""),
            str(account or ""),
        )
        unique_keys.setdefault(uk, (row, account))
        job_keys.append((row, uk))

    dedup_results: dict[tuple[str, int, str, str, str], tuple[bool, str, str]] = {}
    with ThreadPoolExecutor(max_workers=workers or WORKERS) as pool:
        fut_map = {uk: pool.submit(copy_context().run, _one, sample_row, acct)
                   for uk, (sample_row, acct) in unique_keys.items()}
        for done, (uk, fut) in enumerate(fut_map.items(), 1):
            dedup_results[uk] = fut.result()
            if done % 200 == 0:
                log(f"  ... {done}/{len(fut_map)} (去重唯一键)")

    results: list[tuple[dict[str, Any], bool, str, str]] = []
    for row, uk in job_keys:
        ok, why, ev = dedup_results[uk]
        results.append((row, ok, why, ev))

    ok_n = sum(1 for _, ok, _, _ in results if ok)
    bad = [(r, why) for r, ok, why, _ in results if not ok]
    log(f"时刻级重算：成立 {ok_n} 条 / 不成立 {len(bad)} 条")
    if bad:
        reasons: dict[str, int] = {}
        for _, why in bad:
            reasons[why] = reasons.get(why, 0) + 1
        log("  不成立原因: " + "，".join(f"{k} {v}" for k, v in reasons.items()))
        for r, why in bad[:5]:
            log(f"    {r['last_seen']} {r['src_ip']}:{r['src_port']} → "
                f"{r['dst_ip']}:{r['dst_port']}  [{why}]")

    if evidence:
        lines = ["# 认领清单（逐条证据）", "",
                 f"- 核对条数：{len(results)}",
                 f"- 成立：{ok_n}　不成立：{len(bad)}", "",
                 "| 告警时刻 | 出口:端口 | 目的 | 报告 | 结论 | 重算出的归属 |",
                 "| :--- | :--- | :--- | :--- | :--- | :--- |"]
        for r, ok, why, ev in results:
            lines.append(
                f"| {r['last_seen']} | {r['src_ip']}:{r['src_port']} | "
                f"{r['dst_ip']}:{r['dst_port']} | {r.get('_report') or '-'} | "
                f"{'成立' if ok else why} | {ev} |")
        Path(evidence).parent.mkdir(parents=True, exist_ok=True)
        Path(evidence).write_text("\n".join(lines) + "\n", encoding="utf-8")
        log(f"[√] 认领清单已写到 {evidence}")

    handed_off = 0
    if reset_bad and bad:
        # 退回要有上限：同一个事件被退回 3 次还在错，说明数据本身有歧义，
        # 再退也是来回转圈，转人工比继续转更有用。
        cap = int(config.CLAIM_RESET_MAX)
        requeue: list[tuple[str, str]] = []
        for r, why in bad:
            fp = r["fingerprint"]
            current = conn.execute(
                "SELECT claim_resets FROM daily_events WHERE fingerprint = ?", (fp,)
            ).fetchone()
            done_n = int((current[0] if current and current[0] is not None else 0) or 0) + 1
            if done_n >= cap:
                # 同时写进 handoffs 表，`--handoff` 才看得见（它读的是那张表）
                conn.execute(
                    """INSERT OR REPLACE INTO handoffs
                       (fingerprint, alert_date, subject, reason, score, report_path,
                        created_at, resolved)
                       VALUES (?,?,?,?,?,NULL,?,0)""",
                    (fp, r.get("alert_date") or "", r["src_ip"],
                     f"认领核对连续 {done_n} 次不成立：{why}", int(r.get("risk_score") or 0),
                     utils.fmt(utils.parse_ts(r["last_seen"])) if r.get("last_seen") else ""),
                )
                conn.execute(
                    """UPDATE daily_events SET state='needs_human', claim_resets=?,
                       is_processed=0, processed_at=NULL, analysis_kind=NULL, report_path=NULL,
                       lease_until=NULL, worker=NULL,
                       note=? WHERE fingerprint = ? AND analysis_kind = 'related'""",
                    (done_n, f"认领核对连续 {done_n} 次不成立，转人工：{why}（{r['last_seen']} "
                             f"{r['src_ip']}:{r['src_port']} → {r['dst_ip']}:{r['dst_port']}）", fp),
                )
                handed_off += 1
            else:
                requeue.append((done_n, fp))
        if requeue:
            conn.executemany(
                """UPDATE daily_events SET state='pending', claim_resets=?, is_processed=0,
                   processed_at=NULL, analysis_kind=NULL, report_path=NULL, lease_until=NULL,
                   worker=NULL, attempts=0,
                   note='时刻级核对不成立，退回重分析（第 ' || ? || ' 次，claim_audit）'
                   WHERE fingerprint = ? AND analysis_kind = 'related'""",
                [(n, n, fp) for n, fp in requeue],
            )
        conn.commit()
        if requeue:
            log(f"[√] 已把 {len(requeue)} 条退回待处理队列")
        if handed_off:
            log(f"[!] {handed_off} 条已退回 {cap} 次仍不成立，转人工（--handoff 可见）")
    conn.close()
    return {
        "checked": len(results),
        "ok": ok_n,
        "bad": len(bad),
        "requeued": len(bad) - handed_off if (reset_bad and bad) else 0,
        "handed_off": handed_off,
        "skipped": skipped,
        "results": results,
    }
