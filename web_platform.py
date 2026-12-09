# -*- coding: utf-8 -*-
"""校园网攻击溯源与跨阶段攻击链可视化分析平台 (Flask 单文件零外网依赖版)。

功能概览：
  1. 态势总览：告警队列、处置分流、风险分布和可核查证据的 MITRE ATT&CK 战术矩阵；
  2. 报告智能检索与精读台：支持按综合高危分 (P0→P3) 排序，按 IP / 账号 / MAC / 交换机 / 攻击手法 /
     置信度 / 处置目录毫秒级检索；内置完整 GFM Markdown 告警框渲染、溯源图灯箱放大与 JSON 证据检视；
  3. 跨阶段攻击链工作台：展示 CGNAT 感知实体聚合出的失陷闭环、多阶段驻留、跳板外攻与横向移动链，
     提供交互式 Kill-Chain 阶段步进图、按时间轴排列的攻防流水及一键跳转关联溯源报告。

启动方式：
    python web_platform.py                    # 默认监听 http://127.0.0.1:5050
    python web_platform.py --port 8080 --dir behavior_report
"""
from __future__ import annotations

import argparse
import io
import json
import os
import sqlite3
import sys
import threading
import time
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from flask import Flask, Response, abort, jsonify, render_template_string, request, send_file

import attack_chain
import config
import daily_scheduler
import ip_classification_view
import utils
from dsh_integration.harness_bridge import inspect_integration_status
from super_agent.router import SuperAgentRouter
from super_agent.worker import configure_runtime_llm, get_runtime_llm_status

app = Flask(__name__)
ip_classification_view.register_routes(app)
_SA_ROUTER: SuperAgentRouter | None = None
_SCHEDULER: daily_scheduler.DailyScheduler | None = None
_SCHEDULER_BINDING: tuple[str, str] = ("", "")


def get_sa_router() -> SuperAgentRouter:
    global _SA_ROUTER
    if _SA_ROUTER is None:
        _SA_ROUTER = SuperAgentRouter()
        _SA_ROUTER.bootstrap_if_empty()
    return _SA_ROUTER


def _platform_clock() -> datetime:
    now_dt = datetime.now(_SHANGHAI)
    try:
        y_date = datetime.fromisoformat(_yesterday()).date()
        expected_today = y_date + timedelta(days=1)
        if expected_today != now_dt.date():
            return datetime.combine(expected_today, now_dt.timetz())
    except ValueError:
        pass
    return now_dt


def get_scheduler() -> daily_scheduler.DailyScheduler:
    global _SCHEDULER, _SCHEDULER_BINDING
    db_p = str(Path(_STATE["db_path"] or config.STATE_DB).resolve())
    rep_p = str(Path(_STATE["report_dir"] or config.REPORT_DIR).resolve())
    if _SCHEDULER is None or _SCHEDULER_BINDING != (db_p, rep_p):
        _SCHEDULER = daily_scheduler.DailyScheduler(
            db_path=db_p,
            report_dir=rep_p,
            on_index_reload=reload_index,
            sa_sync_fn=lambda day, tier, cap: get_sa_router().sync_daily_findings(
                day, min_tier=tier, max_new_tickets=cap, state_db=db_p, report_dir=rep_p,
            ),
            clock_fn=_platform_clock,
        )
        _SCHEDULER_BINDING = (db_p, rep_p)
    return _SCHEDULER

_LOCK = threading.RLock()
_SHANGHAI = timezone(timedelta(hours=8), "Asia/Shanghai")
_STATE: dict[str, Any] = {
    "loaded_at": "",
    "report_dir": "",
    "db_path": "",
    "reports": [],
    "report_by_id": {},
    "chains": [],
    "chain_by_id": {},
    "stats": {},
}


def _safe_rel(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.name


def _yesterday() -> str:
    return (datetime.now(_SHANGHAI).date() - timedelta(days=1)).isoformat()


def _empty_db_summary() -> dict[str, Any]:
    return {
        "total_events": 0, "done_events": 0, "pending_events": 0,
        "needs_human": 0, "related_claimed": 0, "dates": [],
    }


def _build_index(report_dir: Path, db_path: Path) -> dict[str, Any]:
    t0 = time.monotonic()
    chains: list[dict[str, Any]] = []
    batch_dates: dict[str, str] = {}
    db_summary_by_day: dict[str, dict[str, Any]] = {}
    chain_list_by_entity: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    if db_path.is_file():
        with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
            batch_dates = attack_chain.report_batch_dates(conn)
            for row in conn.execute(
                """SELECT alert_date, count(*),
                          sum(CASE WHEN state='done' THEN 1 ELSE 0 END),
                          sum(CASE WHEN state='pending' THEN 1 ELSE 0 END),
                          sum(CASE WHEN state='needs_human' THEN 1 ELSE 0 END),
                          sum(CASE WHEN state='done' AND analysis_kind='related' THEN 1 ELSE 0 END)
                   FROM daily_events WHERE coalesce(state,'')!='archived' GROUP BY alert_date"""
            ):
                raw_day, total, done, pending, needs_human, related = row
                if day := attack_chain.normalize_alert_date(raw_day):
                    db_summary_by_day[day] = {
                        "total_events": total, "done_events": done, "pending_events": pending,
                        "needs_human": needs_human, "related_claimed": related, "dates": [day],
                    }
        chains, _ = attack_chain.correlate_from_db(
            db_path, report_dir=report_dir, split_by_date=True, batch_dates=batch_dates,
        )
        for chain in chains:
            for entity in {chain.get("entity"), chain.get("target_entity")} - {None, ""}:
                chain_list_by_entity[chain["alert_date"], entity].append(chain)

    reports: list[dict[str, Any]] = []
    report_by_id: dict[str, dict[str, Any]] = {}
    report_lookup_by_name: dict[tuple[str, str], str] = {}

    if report_dir.is_dir():
        for side in sorted(report_dir.rglob("*.md.json")):
            if any(part.startswith("_") or part.startswith(".") for part in side.parts):
                continue
            md_path = Path(str(side)[:-5])
            if not md_path.is_file():
                continue
            try:
                ev = json.loads(side.read_text(encoding="utf-8-sig"))
            except (OSError, ValueError):
                continue

            rel_id = _safe_rel(md_path, report_dir)
            report_day = attack_chain.report_alert_date(ev, md_path, batch_dates)
            png_path = md_path.with_name(md_path.stem + ".png")
            final_path = md_path.with_name("FINAL_REPORT_" + md_path.name)
            has_png = png_path.is_file()
            has_final = final_path.is_file()

            subject = str(ev.get("subject") or "")
            attacker = str(ev.get("attacker") or "")
            victim_user = str((ev.get("victim_identity") or {}).get("username") or "")

            def _pick_matching_chain(ent_key: str) -> dict[str, Any] | None:
                cands = chain_list_by_entity.get((report_day, ent_key)) or []
                for cand in cands:
                    scope = cand.get("attacker_scope") or ""
                    if scope and attacker:
                        # 带外部 /24 来源限定的纯入向链，仅绑定给来自同一 /24 网段的入向报告！
                        atk_parts = attacker.split(".")
                        atk_net = f"{atk_parts[0]}.{atk_parts[1]}.{atk_parts[2]}.0/24" if len(atk_parts) == 4 else attacker
                        if atk_net != scope:
                            continue
                    return cand
                return None

            c_info = (
                _pick_matching_chain(subject)
                or (_pick_matching_chain(victim_user) if victim_user else None)
            )
            if c_info is None:
                for sip in ev.get("static_ips") or []:
                    c_hit = _pick_matching_chain(str(sip))
                    if c_hit is not None:
                        c_info = c_hit
                        break

            rank = attack_chain.rank_report(ev, c_info, include_attck_audit=True)

            # 组装全文搜索词袋（IP、账号、MAC、位置、攻击名、风险标签，含同日并入告警）
            raw_alerts = ev.get("raw_alerts") or []
            attack_set = list(dict.fromkeys(
                [str(r.get("attack") or "") for r in raw_alerts if isinstance(r, dict) and r.get("attack")]
                + [str(r.get("attack") or "") for r in (ev.get("alerts_detail") or []) if isinstance(r, dict) and r.get("attack")]
                + [str(r.get("attack") or "") for r in (ev.get("merged_alert_details") or []) if isinstance(r, dict) and r.get("attack")]
            ))
            v_ident = ev.get("victim_identity") or {}
            mac = str(v_ident.get("mac") or ev.get("device_mac") or "")
            loc = str(v_ident.get("location") or ev.get("device_location") or "")
            pub_ips = ev.get("public_ips") or []
            cgnat_ips = ev.get("cgnat_ips") or []

            search_blob = " ".join([
                rel_id, subject, attacker, victim_user, mac, loc,
                " ".join(str(x) for x in pub_ips),
                " ".join(str(x) for x in cgnat_ips),
                " ".join(attack_set[:15]),
                " ".join(str(t) for t in (ev.get("risk_tags") or [])),
                rank["priority_tier"],
                rank["chain_label"],
            ]).lower()

            item = {
                "id": rel_id,
                "alert_date": report_day,
                "filename": md_path.name,
                "kind": str(ev.get("kind") or md_path.parent.name),
                "category": str(ev.get("category") or "other"),
                "category_label": str(ev.get("category_label") or ""),
                "subject": subject,
                "attacker": attacker,
                "victim_user": victim_user,
                "mac": mac,
                "location": loc,
                "public_ips": pub_ips[:4],
                "cgnat_ips": cgnat_ips[:4],
                "alert_time": str(ev.get("alert_time") or ""),
                "window": ev.get("window") or [],
                "confidence": str(ev.get("confidence") or "none"),
                "total_out_bytes": int(ev.get("total_out_bytes") or 0),
                "alert_total": int(ev.get("alert_total") or ev.get("attack_rows") or ev.get("event_count") or len(raw_alerts)),
                "merged_count": int(ev.get("merged_count") or len(ev.get("merged_alerts") or [])),
                "spread_targets": int(ev.get("spread_targets") or ev.get("dests") or 0),
                "risk_tags": (ev.get("risk_tags") or [])[:4],
                "top_attacks": attack_set[:4],
                "has_png": has_png,
                "png_rel": _safe_rel(png_path, report_dir) if has_png else "",
                "has_final": has_final,
                "final_rel": _safe_rel(final_path, report_dir) if has_final else "",
                "priority_score": rank["priority_score"],
                "priority_tier": rank["priority_tier"],
                "priority_short": rank["priority_tier"].split("-")[0],
                "priority_reasons": rank["priority_reasons"],
                "score_breakdown": rank.get("score_breakdown") or {},
                "tactics": rank["tactics"],
                "_attck_audit": rank["attck_audit"],
                "chain_id": rank["chain_id"],
                "chain_label": rank["chain_label"],
                "_c_info": c_info,
                "_search": search_blob,
                "_md_path": str(md_path),
                "_json_path": str(side),
                "_final_path": str(final_path) if has_final else "",
            }
            reports.append(item)
            report_by_id[rel_id] = item
            report_lookup_by_name[report_day, md_path.name] = rel_id

    # 第二遍：同实体主从报告去重校准（防止同一台受害服务器被 20 个扫描源生成 20 份入向报告同时霸占 P0 前排）
    reports.sort(
        key=lambda r: (
            1 if r["kind"] in ("outbound", "device_only") else 0,
            r["priority_score"],
            r["alert_total"],
            r["total_out_bytes"],
        ),
        reverse=True,
    )
    seen_primary_entities: set[tuple[str, str]] = set()
    for r in reports:
        cid = r["chain_id"]
        c_obj = r.pop("_c_info", None)
        # 无论是否形成跨阶段攻击链，同一实名账号或非共享单机受害资产只保留最高分首份为主报告，其余折叠降权避免单机霸榜！
        dedup_key = cid
        if not dedup_key:
            if r["kind"] == "outbound" and r["subject"]:
                dedup_key = f"acct:{r['subject']}"
            elif r["victim_user"]:
                dedup_key = f"acct:{r['victim_user']}"
            elif r["kind"] in ("inbound", "lateral", "device_only") and r["subject"] and not utils.is_shared_nat(r["subject"]):
                dedup_key = f"host:{r['subject']}"
        if dedup_key:
            day_entity = (r["alert_date"], dedup_key)
            if day_entity in seen_primary_entities:
                # 只在需要重新评分时读取证据，避免整个索引保留报告原文。
                try:
                    secondary = json.loads(Path(r["_json_path"]).read_text(encoding="utf-8-sig"))
                except (OSError, ValueError):
                    continue
                rk2 = attack_chain.rank_report(secondary, c_obj, is_secondary_for_entity=True)
                r["priority_score"] = rk2["priority_score"]
                r["priority_tier"] = rk2["priority_tier"]
                r["priority_short"] = rk2["priority_tier"].split("-")[0]
                r["priority_reasons"] = rk2["priority_reasons"]
                r["score_breakdown"] = rk2.get("score_breakdown") or {}
            else:
                seen_primary_entities.add(day_entity)

    reports.sort(key=lambda r: (r["priority_score"], r["alert_total"], r["total_out_bytes"]), reverse=True)

    # 把攻击链中的 report_path 关联到平台的报告 rel_id，支持一键跳转
    reports_by_day: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for report in reports:
        reports_by_day[report["alert_date"]].append(report)
    chains_by_day: dict[str, list[dict[str, Any]]] = defaultdict(list)
    chain_by_id: dict[str, dict[str, Any]] = {}
    for c in chains:
        day = c["alert_date"]
        chains_by_day[day].append(c)
        linked_ids = []
        for rp in c.get("reports") or []:
            rid = report_lookup_by_name.get((day, attack_chain.report_file_name(rp)))
            if rid and rid not in linked_ids:
                linked_ids.append(rid)
        if not linked_ids:
            targets = {c.get("entity"), c.get("target_entity")} - {None, ""}
            scope = c.get("attacker_scope") or ""
            for r in reports_by_day.get(day, ()):
                if r["subject"] in targets or (r["victim_user"] and r["victim_user"] in targets):
                    if scope and r["attacker"]:
                        ap = r["attacker"].split(".")
                        anet = f"{ap[0]}.{ap[1]}.{ap[2]}.0/24" if len(ap) == 4 else r["attacker"]
                        if anet != scope:
                            continue
                    linked_ids.append(r["id"])
                    if len(linked_ids) >= 4:
                        break
        c["linked_report_ids"] = linked_ids
        chain_by_id[c["chain_id"]] = c

    db_summary = _empty_db_summary()
    db_summary["dates"] = sorted(db_summary_by_day, reverse=True)
    for field in ("total_events", "done_events", "pending_events", "needs_human", "related_claimed"):
        db_summary[field] = sum(day[field] for day in db_summary_by_day.values())

    dates = sorted(set(db_summary_by_day) | (set(reports_by_day) - {""}), reverse=True)
    index_ms = round((time.monotonic() - t0) * 1000, 1)
    daily = {
        day: {
            "reports": reports_by_day.get(day, []),
            "chains": chains_by_day.get(day, []),
            "stats": _summarize_index(reports_by_day.get(day, []), chains_by_day.get(day, []),
                                      db_summary_by_day.get(day, _empty_db_summary()), index_ms),
        }
        for day in dates
    }
    return {
        "loaded_at": datetime.now(_SHANGHAI).strftime("%Y-%m-%d %H:%M:%S"),
        "report_dir": str(report_dir.resolve()),
        "db_path": str(db_path.resolve()),
        "reports": reports,
        "report_by_id": report_by_id,
        "report_by_day_and_name": report_lookup_by_name,
        "chains": chains,
        "chain_by_id": chain_by_id,
        "stats": _summarize_index(reports, chains, db_summary, index_ms),
        "daily": daily,
        "dates": dates,
    }


def _summarize_index(
    reports: list[dict[str, Any]], chains: list[dict[str, Any]], db_summary: dict[str, Any], index_ms: float = 0,
) -> dict[str, Any]:
    by_kind = Counter(r["kind"] for r in reports)
    by_tier = Counter(r["priority_short"] for r in reports)
    by_conf = Counter(r["confidence"] for r in reports)
    by_arch = Counter(c["archetype_label"] for c in chains)

    tactic_order = [
        ("TA0043", "侦察扫描", 1),
        ("TA0007", "校内服务发现", 1),
        ("TA0006", "凭据访问", 2),
        ("TA0001", "初始访问", 3),
        ("TA0002", "代码执行", 3),
        ("TA0003", "持久化驻留", 4),
        ("TA0011", "命令与控制", 5),
        ("TA0008", "横向移动", 6),
        ("TA0010", "数据窃取", 7),
        ("TA0040", "影响", 7),
    ]
    tac_report_cnt: Counter[str] = Counter()
    tac_chain_cnt: Counter[str] = Counter()
    tac_only_cnt: Counter[str] = Counter()
    for r in reports:
        for t in r["tactics"]:
            tac_report_cnt[t["id"]] += 1
            if not r["_attck_audit"]["by_tactic"][t["id"]]["techniques"]:
                tac_only_cnt[t["id"]] += 1
    for c in chains:
        for t in {x["tactic_id"] for x in c["tactics"]}:
            tac_chain_cnt[t] += 1

    attck_matrix = [
        {
            "tactic_id": tid,
            "name": tname,
            "stage": stg,
            "reports": tac_report_cnt.get(tid, 0),
            "tactic_only_reports": tac_only_cnt.get(tid, 0),
            "chains": tac_chain_cnt.get(tid, 0),
        }
        for tid, tname, stg in tactic_order
    ]

    return {
        "db": db_summary,
        "report_total": len(reports),
        "png_total": sum(1 for r in reports if r["has_png"]),
        "final_total": sum(1 for r in reports if r["has_final"]),
        "chain_total": len(chains),
        "closed_loop_chains": sum(
            1 for c in chains if c["archetype"] in ("compromise_closed_loop", "active_post_exploitation", "compromised_pivot")
        ),
        "by_kind": dict(by_kind),
        "by_tier": {"P0": by_tier.get("P0", 0), "P1": by_tier.get("P1", 0), "P2": by_tier.get("P2", 0), "P3": by_tier.get("P3", 0)},
        "by_confidence": dict(by_conf),
        "by_archetype": dict(by_arch),
        "attck_matrix": attck_matrix,
        "attck_unmapped_reports": sum(not r["tactics"] for r in reports),
        "index_ms": index_ms,
    }

def _index_stamp(report_dir: Path, db_path: Path) -> tuple[Any, ...]:
    paths = [db_path, db_path.with_name(db_path.name + "-wal"), report_dir]
    if report_dir.is_dir():
        for p in report_dir.iterdir():
            if p.is_dir() and not p.name.startswith(("_", ".")):
                paths.append(p)
                if attack_chain.normalize_alert_date(p.name):
                    paths.extend(sub for sub in p.iterdir() if sub.is_dir() and not sub.name.startswith(("_", ".")))
    stamps = []
    for path in sorted(paths):
        try:
            attrs = path.stat()
        except FileNotFoundError:
            continue
        stamps.append((str(path), attrs.st_mtime_ns, attrs.st_size))
    return (_yesterday(), tuple(stamps))


def reload_index() -> None:
    with _LOCK:
        rep_dir = Path(_STATE["report_dir"] or config.REPORT_DIR)
        db_path = Path(_STATE["db_path"] or config.STATE_DB)
        stamp = _index_stamp(rep_dir, db_path)
        fresh = _build_index(rep_dir, db_path)
        _STATE.update(fresh, source_stamp=stamp, checked_at=time.monotonic())


def _ensure_current_index() -> None:
    if not _STATE.get("auto_refresh_index", True):
        return
    with _LOCK:
        stamp = _STATE.get("source_stamp")
        if stamp and stamp[0] == _yesterday() and time.monotonic() - _STATE["checked_at"] < 10:
            return
        rep_dir = Path(_STATE["report_dir"] or config.REPORT_DIR)
        db_path = Path(_STATE["db_path"] or config.STATE_DB)
        if _index_stamp(rep_dir, db_path) != stamp:
            reload_index()
        else:
            _STATE["checked_at"] = time.monotonic()


def _daily_index(day: str) -> dict[str, Any]:
    return _STATE.get("daily", {}).get(day) or {
        "reports": [], "chains": [],
        "stats": _summarize_index([], [], _empty_db_summary(), _STATE.get("stats", {}).get("index_ms", 0)),
    }


def _public_report_row(r: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in r.items() if not k.startswith("_")}


@app.get("/api/overview")
def api_overview():
    _ensure_current_index()
    day = _yesterday()
    sched_state = get_scheduler().get_full_state(include_live_preflight=False)
    with _LOCK:
        daily = _daily_index(day)
        top_reports = [_public_report_row(r) for r in daily["reports"][:8]]
        top_chains = [
            {k: v for k, v in c.items() if k != "timeline"}
            for c in daily["chains"][:8]
        ]
        return jsonify({
            "loaded_at": _STATE["loaded_at"],
            "alert_date": day,
            "stats": daily["stats"],
            "top_reports": top_reports,
            "top_chains": top_chains,
            "schedule": {
                "config": sched_state["config"],
                "timing": sched_state["timing"],
                "running_job": sched_state["running_job"],
                "yesterday_counts": sched_state["yesterday_counts"],
                "yesterday_last_run": sched_state["yesterday_last_run"],
                "latest_completed_date": sched_state["archive"]["latest_completed_date"],
            },
        })


@app.post("/api/reload")
def api_reload():
    reload_index()
    with _LOCK:
        day = _yesterday()
        return jsonify({"ok": True, "loaded_at": _STATE["loaded_at"], "alert_date": day, "stats": _daily_index(day)["stats"]})


def _safe_int(val: Any, default: int, lo: int, hi: int) -> int:
    try:
        n = int(val) if val not in (None, "") else default
    except (TypeError, ValueError):
        n = default
    return min(hi, max(lo, n))


def _history_bounds(day: str) -> tuple[str, str]:
    start = request.args.get("from", "").strip()
    end = request.args.get("to", "").strip()
    if any(value and attack_chain.normalize_alert_date(value) != value for value in (start, end)):
        abort(400, description="请选择有效的起止日期。")
    if start and end and start > end:
        abort(400, description="开始日期须早于或等于结束日期。")
    latest = (datetime.fromisoformat(day).date() - timedelta(days=1)).isoformat()
    return start, min(end, latest) if end else latest


def _select_period(items_key: str, day: str, scope: str) -> list[dict[str, Any]]:
    if scope != "history":
        return _daily_index(day)[items_key]
    start, end = _history_bounds(day)
    return [row for row in _STATE[items_key] if row["alert_date"] and start <= row["alert_date"] <= end]


@app.get("/api/history")
def api_history():
    _ensure_current_index()
    day = _yesterday()
    with _LOCK:
        dates = [date for date in _STATE["dates"] if date < day]
        return jsonify({
            "dates": dates, "latest_allowed": _history_bounds(day)[1],
            "reports": sum(len(_STATE["daily"][date]["reports"]) for date in dates),
            "events": sum(_STATE["daily"][date]["stats"]["db"]["total_events"] for date in dates),
        })


@app.get("/api/reports")
def api_reports():
    _ensure_current_index()
    scope = request.args.get("scope", "daily")
    q = (request.args.get("q") or "").strip().lower()
    kind = (request.args.get("kind") or "").strip()
    tier = (request.args.get("tier") or "").strip().upper()
    conf = (request.args.get("confidence") or "").strip()
    tactic = (request.args.get("tactic") or "").strip().upper()
    only_png = request.args.get("has_png") == "1"
    only_chain = request.args.get("has_chain") == "1"
    sort_by = (request.args.get("sort") or "priority").strip()
    page = _safe_int(request.args.get("page"), 1, 1, 100000)
    page_size = _safe_int(request.args.get("page_size"), 30, 10, 100)

    with _LOCK:
        items = _select_period("reports", _yesterday(), scope)
        filtered = []
        for r in items:
            if kind and r["kind"] != kind:
                continue
            if tier and r["priority_short"] != tier:
                continue
            if conf and r["confidence"] != conf:
                continue
            if only_png and not r["has_png"]:
                continue
            if only_chain and not r["chain_id"]:
                continue
            if tactic == "UNMAPPED":
                if r["tactics"]:
                    continue
            elif tactic and not any(t["id"] == tactic for t in r["tactics"]):
                continue
            if q and not all(tok in r["_search"] for tok in q.split()):
                continue
            filtered.append(r)

        if sort_by == "bytes":
            filtered.sort(key=lambda r: (r["total_out_bytes"], r["priority_score"]), reverse=True)
        elif sort_by == "alerts":
            filtered.sort(key=lambda r: (r["alert_total"], r["priority_score"]), reverse=True)
        elif sort_by == "time" or scope == "history":
            filtered.sort(key=lambda r: (r["alert_date"], r["alert_time"], r["priority_score"]), reverse=True)

        total = len(filtered)
        start = (page - 1) * page_size
        sliced = [_public_report_row(r) for r in filtered[start: start + page_size]]
        return jsonify({
            "total": total,
            "page": page,
            "page_size": page_size,
            "items": sliced,
        })


@app.get("/api/report_detail")
def api_report_detail():
    _ensure_current_index()
    rid = (request.args.get("id") or "").strip()
    with _LOCK:
        item = _STATE["report_by_id"].get(rid)
        if not item:
            abort(404, description="Report not found")
        try:
            md_text = Path(item["_md_path"]).read_text(encoding="utf-8", errors="replace")
            evidence = json.loads(Path(item["_json_path"]).read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            abort(404, description="Report file missing or unreadable")
        final_text = ""
        if item["_final_path"] and Path(item["_final_path"]).is_file():
            final_text = Path(item["_final_path"]).read_text(encoding="utf-8", errors="replace")
        chain = _STATE["chain_by_id"].get(item["chain_id"]) if item["chain_id"] else None
        return jsonify({
            "meta": _public_report_row(item),
            "markdown": md_text,
            "final_markdown": final_text,
            "evidence": evidence,
            "chain": chain,
            "attck_audit": item["_attck_audit"],
            "daily_date": _yesterday(),
        })


@app.get("/api/chains")
def api_chains():
    _ensure_current_index()
    scope = request.args.get("scope", "daily")
    q = (request.args.get("q") or "").strip().lower()
    archetype = (request.args.get("archetype") or "").strip()
    tactic = (request.args.get("tactic") or "").strip().upper()
    page = _safe_int(request.args.get("page"), 1, 1, 100000)
    page_size = _safe_int(request.args.get("page_size"), 25, 10, 100)

    with _LOCK:
        filtered = []
        for c in _select_period("chains", _yesterday(), scope):
            if archetype and c["archetype"] != archetype and c["archetype_label"] != archetype:
                continue
            if tactic and not any(t["tactic_id"] == tactic for t in c["tactics"]):
                continue
            if q:
                blob = f"{c['entity']} {c['archetype_label']} {' '.join(c['attacks'])}".lower()
                if not all(tok in blob for tok in q.split()):
                    continue
            filtered.append(c)
        total = len(filtered)
        start = (page - 1) * page_size
        return jsonify({
            "total": total,
            "page": page,
            "page_size": page_size,
            "items": filtered[start: start + page_size],
        })


@app.get("/api/history/events")
def api_history_events():
    _ensure_current_index()
    start, end = _history_bounds(_yesterday())
    page = _safe_int(request.args.get("page"), 1, 1, 100000)
    page_size = _safe_int(request.args.get("page_size"), 30, 10, 100)
    clauses = ["alert_date <= ?"]
    params: list[Any] = [end]
    if start:
        clauses.append("alert_date >= ?")
        params.append(start)
    if severity := request.args.get("severity", "").strip().upper():
        clauses.append("severity = ?")
        params.append(severity)
    for token in request.args.get("q", "")[:180].strip().lower().split():
        clauses.append("instr(lower(coalesce(src_ip, '') || ' ' || coalesce(dst_ip, '') || ' ' || coalesce(attack_name, '')), ?) > 0")
        params.append(token)

    with _LOCK:
        db_path = Path(_STATE["db_path"])
        report_ids = _STATE["report_by_day_and_name"]
    clauses.append("coalesce(state,'')!='archived'")
    rows = []
    total = 0
    if db_path.is_file():
        where = " AND ".join(clauses)
        with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
            conn.row_factory = sqlite3.Row
            columns = {r[1] for r in conn.execute("PRAGMA table_info(daily_events)")}
            coverage = ("tracked,covered_count,identity_mode" if "tracked" in columns else
                        "0 AS tracked,0 AS covered_count,'' AS identity_mode")
            total = conn.execute(f"SELECT count(*) FROM daily_events WHERE {where}", params).fetchone()[0]
            for source in conn.execute(
                f"""SELECT alert_date, src_ip, src_port, dst_ip, dst_port, protocol, attack_name, severity,
                           action, direction, last_seen, event_count, state, report_path,
                           fingerprint, {coverage}
                    FROM daily_events WHERE {where}
                    ORDER BY alert_date DESC, last_seen DESC, fingerprint LIMIT ? OFFSET ?""",
                (*params, page_size, (page - 1) * page_size),
            ):
                row = dict(source)
                report_name = attack_chain.report_file_name(row.pop("report_path"))
                row["report_id"] = report_ids.get((row["alert_date"], report_name), "")
                rows.append(row)
    return jsonify({"total": total, "page": page, "page_size": page_size, "items": rows})


@app.get("/api/history/events/<fingerprint>/alerts")
def api_event_alerts(fingerprint):
    with _LOCK:
        db_path = Path(_STATE["db_path"])
    offset = max(0, request.args.get("offset", 0, type=int))
    if not db_path.is_file() or len(fingerprint) != 64:
        abort(404)
    with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
        if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='event_alerts'").fetchone():
            abort(404)
        rows = conn.execute(
            """SELECT raw_json,hits,covered FROM event_alerts WHERE event_id=?
               ORDER BY json_extract(raw_json,'$[0]') DESC,alert_key LIMIT 51 OFFSET ?""",
            (fingerprint, offset),
        ).fetchall()
    items = []
    for raw_json, hits, covered in rows[:50]:
        time,src,sport,dst,dport,protocol,*_ = json.loads(raw_json)
        items.append(dict(time=time,src=src,sport=sport,dst=dst,dport=dport,protocol=protocol,
                          hits=hits,covered=covered))
    return jsonify(items=items,next_offset=offset+50 if len(rows)>50 else None)


@app.get("/api/asset/<path:subpath>")
def api_asset(subpath: str):
    with _LOCK:
        root = Path(_STATE["report_dir"]).resolve()
    target = (root / subpath).resolve()
    try:
        target.relative_to(root)
    except ValueError:
        abort(403)
    if not target.is_file() or target.suffix.lower() not in (".png", ".mmd", ".svg"):
        abort(404)
    return send_file(str(target))


# --------------------------------------------------------------------------
# Super-Agent Collaboration Hub APIs (Router / Ticket-Worker / Env / Watchdog)
# --------------------------------------------------------------------------
@app.get("/api/sa/state")
def api_sa_state():
    router = get_sa_router()
    status_filter = (request.args.get("status") or "").strip()
    q = (request.args.get("q") or "").strip()
    llm_st = get_runtime_llm_status()
    return jsonify({
        "summary": router.store.summary_counts(),
        "llm": llm_st,
        "dsh_framework": inspect_integration_status("set" if llm_st.get("has_api_key") else ""),
        "tickets": router.store.list_tickets(status=status_filter, q=q, limit=60),
        "checkpoints": router.store.list_checkpoints(status="pending"),
        "router_chat": router.store.list_router_chat(limit=30),
        "watchdog_events": router.store.list_watchdog_events(limit=30),
        "env_profile": router.env_agent.load_or_default(),
    })


@app.get("/api/sa/ticket")
def api_sa_ticket():
    router = get_sa_router()
    tid = (request.args.get("id") or "").strip()
    t = router.store.get_ticket(tid)
    if not t:
        abort(404, description="Ticket not found")
    all_chk = [c for c in router.store.list_checkpoints() if c["ticket_id"] == tid]
    return jsonify({
        "ticket": t,
        "messages": router.store.get_messages(tid),
        "receipts": router.store.get_tool_receipts(tid),
        "checkpoints": all_chk,
    })


@app.post("/api/sa/chat")
def api_sa_chat():
    router = get_sa_router()
    body = request.get_json(silent=True) or {}
    msg = str(body.get("message") or "").strip()
    tid = str(body.get("ticket_id") or "").strip()
    out = router.handle_human_message(msg, ticket_id=tid)
    out["summary"] = router.store.summary_counts()
    return jsonify(out)


@app.post("/api/sa/checkpoint")
def api_sa_checkpoint():
    router = get_sa_router()
    body = request.get_json(silent=True) or {}
    cid = str(body.get("checkpoint_id") or "").strip()
    decision = str(body.get("decision") or "").strip()
    if not cid or not decision:
        abort(400, description="Missing checkpoint_id or decision")
    out = router.decide_checkpoint(cid, decision)
    out["summary"] = router.store.summary_counts()
    return jsonify(out)


@app.post("/api/sa/discover")
def api_sa_discover():
    router = get_sa_router()
    prof = router.env_agent.discover(save=True)
    wd = router.watchdog.audit_environment_profile(prof)
    return jsonify({
        "ok": True,
        "profile": prof,
        "watchdog_audit": wd,
        "watchdog_events": router.store.list_watchdog_events(limit=30),
    })


@app.post("/api/sa/llm_config")
def api_sa_llm_config():
    body = request.get_json(silent=True) or {}
    st = configure_runtime_llm(
        api_key=body.get("api_key"),
        base_url=body.get("base_url"),
        model=body.get("model"),
    )
    return jsonify({"ok": True, "llm": get_runtime_llm_status(), "updated": st})


# --------------------------------------------------------------------------
# Continuous Daily Operations & Scheduling APIs
# --------------------------------------------------------------------------
@app.get("/api/schedule/state")
def api_schedule_state():
    live_probe = request.args.get("preflight") == "1"
    return jsonify(get_scheduler().get_full_state(include_live_preflight=live_probe))


@app.post("/api/schedule/config")
def api_schedule_config():
    body = request.get_json(silent=True) or {}
    if body.get("reset_defaults"):
        defaults = daily_scheduler.default_scheduler_config()
        saved = get_scheduler().update_config(defaults)
        return jsonify({"ok": True, "config": saved, "state": get_scheduler().get_full_state()})
    try:
        saved = get_scheduler().update_config(body)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    return jsonify({"ok": True, "config": saved, "state": get_scheduler().get_full_state()})


@app.post("/api/schedule/run")
def api_schedule_run():
    body = request.get_json(silent=True) or {}
    day = str(body.get("alert_date") or "").strip() or None
    override = body.get("override") if isinstance(body.get("override"), dict) else None
    res = get_scheduler().trigger_run(day, trigger_type="manual", override_cfg=override, blocking=False)
    code = 200 if res.get("ok") else 409
    return jsonify(res), code


@app.post("/api/schedule/cancel")
def api_schedule_cancel():
    body = request.get_json(silent=True) or {}
    jid = str(body.get("job_id") or "").strip() or None
    res = get_scheduler().request_cancel(jid)
    return jsonify(res), (200 if res.get("ok") else 404)


@app.post("/api/schedule/preflight")
def api_schedule_preflight():
    return jsonify(get_scheduler().run_preflight_probe())


@app.get("/api/schedule/job")
def api_schedule_job():
    jid = (request.args.get("id") or "").strip()
    job = get_scheduler().get_job(jid)
    if not job:
        abort(404, description="Job run not found")
    return jsonify({"ok": True, "job": job})


@app.post("/api/schedule/retention")
def api_schedule_retention():
    body = request.get_json(silent=True) or {}
    mode = str(body.get("mode") or "preview").strip().lower()
    r_days = body.get("report_retention_days")
    s_days = body.get("state_retention_days")
    sched = get_scheduler()
    if mode == "apply":
        out = sched.apply_retention(r_days, s_days)
        reload_index()
        return jsonify(out)
    return jsonify({"ok": True, "preview": sched.preview_retention(r_days, s_days)})


@app.post("/api/schedule/sync_sa")
def api_schedule_sync_sa():
    body = request.get_json(silent=True) or {}
    day = str(body.get("alert_date") or _yesterday()).strip()
    cfg = get_scheduler().get_config()
    tier = str(body.get("min_tier") or cfg.get("sa_min_tier") or "P1")
    cap = int(body.get("max_new_tickets") or cfg.get("sa_max_new_tickets") or 12)
    db_p = str(Path(_STATE["db_path"] or config.STATE_DB).resolve())
    rep_p = str(Path(_STATE["report_dir"] or config.REPORT_DIR).resolve())
    out = get_sa_router().sync_daily_findings(
        day, min_tier=tier, max_new_tickets=cap, state_db=db_p, report_dir=rep_p,
    )
    return jsonify(out), (200 if out.get("ok") else 400)


FAVICON_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <defs>
    <linearGradient id="ps_bg" x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#1D4ED8"/>
      <stop offset="55%" stop-color="#2563EB"/>
      <stop offset="100%" stop-color="#0D9488"/>
    </linearGradient>
    <linearGradient id="ps_beam" x1="32" y1="16" x2="32" y2="48" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#93C5FD"/>
      <stop offset="65%" stop-color="#5EEAD4"/>
      <stop offset="100%" stop-color="#FBBF24"/>
    </linearGradient>
  </defs>
  <path d="M32 5L54 13.5V29.5C54 43.8 44.6 54.4 32 59C19.4 54.4 10 43.8 10 29.5V13.5L32 5Z" fill="url(#ps_bg)"/>
  <path d="M32 8.2L51 15.6V29.4C51 42 42.8 51.5 32 55.7C21.2 51.5 13 42 13 29.4V15.6L32 8.2Z" stroke="#FFFFFF" stroke-opacity="0.24" stroke-width="1.8"/>
  <path d="M20 20L32 32M44 20L32 32M32 16V32" stroke="#E0F2FE" stroke-width="3.2" stroke-linecap="round"/>
  <path d="M32 32V46" stroke="url(#ps_beam)" stroke-width="4" stroke-linecap="round"/>
  <circle cx="20" cy="20" r="3" fill="#BAE6FD"/>
  <circle cx="32" cy="16" r="3" fill="#BAE6FD"/>
  <circle cx="44" cy="20" r="3" fill="#BAE6FD"/>
  <path d="M32 26.2L37.8 32L32 37.8L26.2 32L32 26.2Z" fill="#0F172A" stroke="#5EEAD4" stroke-width="2.6"/>
  <circle cx="32" cy="46.5" r="5.2" fill="#F59E0B" stroke="#FFFFFF" stroke-width="2.2"/>
</svg>"""
_FAVICON_ICO_CACHE: bytes | None = None


def _get_favicon_ico_bytes() -> bytes | None:
    """使用 4x 超采样渲染方案 A（棱镜归因盾）多尺寸二进制 ICO，供 /favicon.ico 兼容回退。"""
    global _FAVICON_ICO_CACHE
    if _FAVICON_ICO_CACHE is not None:
        return _FAVICON_ICO_CACHE
    try:
        from PIL import Image, ImageDraw
        s = 4  # 256x256 supersampling
        img = Image.new("RGBA", (64 * s, 64 * s), (0, 0, 0, 0))
        mask = Image.new("L", (64 * s, 64 * s), 0)
        mdraw = ImageDraw.Draw(mask)
        shield_pts = [
            (32 * s, 5 * s), (54 * s, int(13.5 * s)), (54 * s, int(29.5 * s)),
            (52 * s, 39 * s), (46 * s, 48 * s), (39 * s, 55 * s),
            (32 * s, 59 * s),
            (25 * s, 55 * s), (18 * s, 48 * s), (12 * s, 39 * s),
            (10 * s, int(29.5 * s)), (10 * s, int(13.5 * s)),
        ]
        mdraw.polygon(shield_pts, fill=255)
        grad = Image.new("RGBA", (64 * s, 64 * s), (0, 0, 0, 0))
        px = grad.load()
        for y in range(64 * s):
            for x in range(64 * s):
                t = max(0.0, min(1.0, ((x + y) / (128.0 * s) - 0.12) / 0.78))
                if t < 0.55:
                    k = t / 0.55
                    r = int(29 + (37 - 29) * k)
                    g = int(78 + (99 - 78) * k)
                    b = int(216 + (235 - 216) * k)
                else:
                    k = (t - 0.55) / 0.45
                    r = int(37 + (13 - 37) * k)
                    g = int(99 + (148 - 99) * k)
                    b = int(235 + (136 - 235) * k)
                px[x, y] = (r, g, b, 255)
        img.paste(grad, (0, 0), mask)
        d = ImageDraw.Draw(img)
        # Converging CGNAT fan-in lines + attribution beam
        d.line([(20 * s, 20 * s), (32 * s, 32 * s)], fill=(224, 242, 254, 255), width=int(3.2 * s))
        d.line([(44 * s, 20 * s), (32 * s, 32 * s)], fill=(224, 242, 254, 255), width=int(3.2 * s))
        d.line([(32 * s, 16 * s), (32 * s, 32 * s)], fill=(224, 242, 254, 255), width=int(3.2 * s))
        d.line([(32 * s, 32 * s), (32 * s, 46 * s)], fill=(94, 234, 212, 255), width=int(4.0 * s))
        for cx, cy in ((20, 20), (32, 16), (44, 20)):
            r = 3 * s
            d.ellipse((cx * s - r, cy * s - r, cx * s + r, cy * s + r), fill=(186, 230, 253, 255))
        # Center prism diamond
        dm_out = [(32 * s, int(24.9 * s)), (int(39.1 * s), 32 * s), (32 * s, int(39.1 * s)), (int(24.9 * s), 32 * s)]
        dm_in = [(32 * s, int(27.4 * s)), (int(36.6 * s), 32 * s), (32 * s, int(36.6 * s)), (int(27.4 * s), 32 * s)]
        d.polygon(dm_out, fill=(94, 234, 212, 255))
        d.polygon(dm_in, fill=(15, 23, 42, 255))
        # Bottom pinpoint target
        cy = int(46.5 * s)
        ro, ri = int(6.3 * s), int(4.4 * s)
        d.ellipse((32 * s - ro, cy - ro, 32 * s + ro, cy + ro), fill=(255, 255, 255, 255))
        d.ellipse((32 * s - ri, cy - ri, 32 * s + ri, cy + ri), fill=(245, 158, 11, 255))

        base = img.resize((64, 64), Image.Resampling.LANCZOS)
        buf = io.BytesIO()
        base.save(buf, format="ICO", sizes=[(16, 16), (32, 32), (64, 64)])
        _FAVICON_ICO_CACHE = buf.getvalue()
        return _FAVICON_ICO_CACHE
    except Exception:
        return None


@app.get("/favicon.svg")
def route_favicon_svg():
    return Response(
        FAVICON_SVG,
        mimetype="image/svg+xml",
        headers={"Cache-Control": "public, max-age=86400"},
    )


@app.get("/favicon.ico")
def route_favicon_ico():
    ico = _get_favicon_ico_bytes()
    if ico:
        return Response(
            ico,
            mimetype="image/x-icon",
            headers={"Cache-Control": "public, max-age=86400"},
        )
    return Response(FAVICON_SVG, mimetype="image/svg+xml")


INDEX_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>校园网攻击溯源与跨阶段攻击链研判平台</title>
<link rel="icon" type="image/svg+xml" href="/favicon.svg?v=2" />
<link rel="alternate icon" type="image/x-icon" href="/favicon.ico?v=2" />
<style>
  :root {
    --bg: #f4f6fb;
    --surface: #ffffff;
    --surface-2: #f8fafc;
    --border: #e2e8f0;
    --border-strong: #cbd5e1;
    --text: #0f172a;
    --text-2: #475569;
    --text-3: #64748b;
    --primary: #2563eb;
    --primary-soft: #eff6ff;
    --p0: #dc2626; --p0-bg: #fef2f2; --p0-bd: #fecaca;
    --p1: #ea580c; --p1-bg: #fff7ed; --p1-bd: #fed7aa;
    --p2: #2563eb; --p2-bg: #eff6ff; --p2-bd: #bfdbfe;
    --p3: #475569; --p3-bg: #f1f5f9; --p3-bd: #cbd5e1;
    --ok: #059669; --ok-bg: #ecfdf5;
    --purple: #7c3aed; --purple-bg: #f5f3ff;
    --teal: #0d9488; --teal-bg: #f0fdfa;
    --radius: 12px;
    --shadow: 0 1px 3px rgba(15, 23, 42, 0.05), 0 4px 12px rgba(15, 23, 42, 0.03);
  }
  [data-theme="dark"] {
    --bg: #0b1120;
    --surface: #111827;
    --surface-2: #1e293b;
    --border: #1f2937;
    --border-strong: #334155;
    --text: #f1f5f9;
    --text-2: #cbd5e1;
    --text-3: #94a3b8;
    --primary: #3b82f6;
    --primary-soft: rgba(59, 130, 246, 0.16);
    --p0-bg: rgba(220, 38, 38, 0.16); --p0-bd: rgba(248, 113, 113, 0.35); --p0: #f87171;
    --p1-bg: rgba(234, 88, 12, 0.16); --p1-bd: rgba(251, 146, 60, 0.35); --p1: #fb923c;
    --p2-bg: rgba(37, 99, 235, 0.16); --p2-bd: rgba(96, 165, 250, 0.35); --p2: #60a5fa;
    --p3-bg: rgba(100, 116, 139, 0.18); --p3-bd: rgba(148, 163, 184, 0.3); --p3: #94a3b8;
    --ok-bg: rgba(5, 150, 105, 0.18); --ok: #34d399;
    --purple-bg: rgba(124, 58, 237, 0.18); --purple: #a78bfa;
    --teal-bg: rgba(13, 148, 136, 0.18); --teal: #2dd4bf;
    --shadow: 0 2px 10px rgba(0, 0, 0, 0.35);
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.55;
    font-size: 14px;
  }
  /* Top Navigation */
  .topbar {
    position: sticky; top: 0; z-index: 50;
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    padding: 0 24px;
    height: 60px;
    display: flex; align-items: center; justify-content: space-between;
    box-shadow: 0 1px 2px rgba(15, 23, 42, 0.03);
  }
  .brand { display: flex; align-items: center; gap: 11px; font-weight: 700; font-size: 16px; letter-spacing: -0.01em; }
  .brand-badge {
    width: 34px; height: 34px; flex-shrink: 0;
    display: flex; align-items: center; justify-content: center;
    filter: drop-shadow(0 1px 2px rgba(15, 23, 42, 0.14));
  }
  .brand-badge svg { width: 100%; height: 100%; display: block; }
  .brand-sub { display: block; font-size: 11px; color: var(--text-3); font-weight: 500; }
  .nav-tabs { display: flex; gap: 4px; }
  .nav-tab {
    border: none; background: transparent; color: var(--text-2);
    padding: 7px 13px; border-radius: 8px; font-size: 13.5px; font-weight: 600;
    cursor: pointer; transition: all 0.15s; display: flex; align-items: center; gap: 5px; white-space: nowrap;
  }
  .nav-tab:hover { background: var(--surface-2); color: var(--text); }
  .nav-tab.active { background: var(--primary-soft); color: var(--primary); }
  a.nav-tab { text-decoration: none; }
  .top-actions { display: flex; align-items: center; gap: 10px; font-size: 12px; color: var(--text-3); }
  .top-actions .btn { white-space: nowrap; }
  .btn {
    border: 1px solid var(--border); background: var(--surface); color: var(--text);
    padding: 6px 12px; border-radius: 8px; font-size: 13px; font-weight: 500;
    cursor: pointer; transition: all 0.15s; display: inline-flex; align-items: center; gap: 6px;
  }
  .btn:hover { border-color: var(--primary); color: var(--primary); }
  .btn-primary { background: var(--primary); color: #fff; border-color: var(--primary); }
  .btn-primary:hover { opacity: 0.92; color: #fff; }

  .container { max-width: 1620px; margin: 0 auto; padding: 20px 24px; }
  .view { display: none; }
  .view.active { display: block; }

  .overview-heading { margin: 4px 0 18px; }
  .overview-heading h1 { margin: 0; font-size: clamp(24px, 3vw, 33px); letter-spacing: -.035em; line-height: 1.18; }
  .overview-heading p { margin: 6px 0 0; color: var(--text-2); font-size: 13px; }
  .period-label { margin: 0 0 12px; color: var(--text-2); font-size: 13px; }
  .daily-empty { padding: clamp(24px, 6vw, 62px); max-width: 780px; }
  .daily-empty h2 { font-size: 23px; margin: 0 0 8px; }
  .daily-empty p { color: var(--text-2); margin-bottom: 18px; }
  .history-filters { display: grid; grid-template-columns: 1fr 1fr minmax(190px, 2fr) 1fr auto; gap: 10px; align-items: end; margin: 14px 0; }
  .history-filters label { display: grid; gap: 4px; font-size: 12px; color: var(--text-2); }
  .history-filters .btn { justify-content: center; min-height: 35px; }
  .history-tools { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  .history-table { width: 100%; min-width: 720px; border-collapse: collapse; font-size: 13px; }
  .history-table th, .history-table td { padding: 11px 12px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; overflow-wrap: anywhere; }
  .history-table th { background: var(--surface-2); color: var(--text-2); white-space: nowrap; }
  .history-table td:first-child { min-width: 116px; white-space: nowrap; }
  .history-table td:nth-child(2) { min-width: 156px; }
  .history-table td:nth-child(3) { min-width: 144px; }
  .history-table .btn { white-space: nowrap; }
  .history-results { margin-top: 15px; }
  #historyReportDialog { background: var(--surface); color: var(--text); width: min(940px, calc(100vw - 24px)); max-height: 88vh; padding: 0; border: 1px solid var(--border); border-radius: 14px; }
  #historyReportDialog::backdrop { background: rgba(5, 12, 26, .6); }
  .history-reader-head { position: sticky; top: 0; z-index: 1; background: var(--surface); padding: 14px 18px; border-bottom: 1px solid var(--border); display: flex; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
  #historyReportContent { padding: 16px 20px; }
  @media (max-width: 1170px) {
    .topbar { height: auto; flex-wrap: wrap; gap: 6px; padding-block: 7px; }
    .nav-tabs { order: 3; width: 100%; }
  }
  @media (max-width: 1000px) { .history-filters { grid-template-columns: repeat(2, minmax(0, 1fr)); } }

  /* KPI Grid */
  .kpi-grid { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 14px; margin-bottom: 18px; }
  @media (max-width: 1200px) { .kpi-grid { grid-template-columns: repeat(3, 1fr); } }
  .kpi-card {
    background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
    padding: 16px 18px; box-shadow: var(--shadow); position: relative; overflow: hidden;
  }
  .kpi-label { font-size: 12px; color: var(--text-3); font-weight: 600; margin-bottom: 6px; }
  .kpi-val { font-size: 26px; font-weight: 800; letter-spacing: -0.03em; line-height: 1.15; font-variant-numeric: tabular-nums; }
  .kpi-sub { font-size: 12px; color: var(--text-3); margin-top: 6px; }

  /* Cards & Grids */
  .grid-2 { display: grid; grid-template-columns: 1.35fr 1fr; gap: 16px; margin-bottom: 18px; }
  @media (max-width: 1100px) { .grid-2 { grid-template-columns: 1fr; } }
  .card {
    background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
    padding: 18px 20px; box-shadow: var(--shadow);
  }
  .card-title {
    font-size: 15px; font-weight: 700; margin: 0 0 14px 0;
    display: flex; align-items: center; justify-content: space-between;
  }
  .card-title span.sub { font-size: 12px; color: var(--text-3); font-weight: 400; }

  .attck-panel { margin-bottom: 18px; }
  .attck-header { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; flex-wrap: wrap; }
  .attck-header h2 { font-size: 18px; letter-spacing: -.015em; margin: 0; }
  .attck-header p { margin: 4px 0 0; color: var(--text-2); font-size: 12.5px; }
  .attck-coverage { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; }
  .attck-coverage span { padding: 5px 8px; color: var(--text-2); }
  .attck-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 184px), 1fr)); gap: 10px; margin-top: 14px; }
  .attck-cell {
    display: grid; grid-template-rows: auto 1fr auto; text-align: left; color: var(--text); font: inherit;
    background: var(--surface-2); border: 1px solid var(--border); border-radius: 12px;
    padding: 13px 14px; cursor: pointer; transition: border-color .15s, box-shadow .15s;
  }
  .attck-cell:hover, .attck-cell:focus-visible { border-color: var(--primary); box-shadow: 0 0 0 2px var(--primary-soft); }
  .attck-cell[aria-pressed="true"] { border-color: var(--primary); background: var(--primary-soft); box-shadow: 0 0 0 2px var(--primary-soft); }
  .ip-kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(185px, 1fr)); gap: 14px; margin-bottom: 18px; }
  .ip-kpi-btn {
    background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
    padding: 16px 18px; box-shadow: var(--shadow); text-align: left; font: inherit; color: var(--text);
    cursor: pointer; transition: border-color .15s, box-shadow .15s, background .15s; width: 100%;
  }
  .ip-kpi-btn:hover, .ip-kpi-btn:focus-visible { border-color: var(--primary); box-shadow: 0 0 0 2px var(--primary-soft); outline: none; }
  .ip-kpi-btn[aria-pressed="true"] { border-color: var(--primary); background: var(--primary-soft); box-shadow: 0 0 0 2px var(--primary-soft); }
  .ip-cat-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px; margin-top: 14px; }
  @media (max-width: 1050px) { .ip-cat-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
  @media (max-width: 560px) { .ip-cat-grid { grid-template-columns: 1fr; } }
  .ip-coverage { margin-top: 14px; padding-top: 12px; border-top: 1px solid var(--border); font-size: 12.5px; color: var(--text-2); }
  .ip-coverage summary { font-weight: 600; color: var(--text); cursor: pointer; user-select: none; }
  .ip-coverage p { margin: 8px 0 6px; color: var(--text-2); }
  .ip-coverage ul { margin: 6px 0 0; padding-left: 20px; display: grid; grid-template-columns: repeat(auto-fit, minmax(290px, 1fr)); gap: 4px 18px; }
  .ip-filters { display: grid; grid-template-columns: minmax(220px, 2fr) 1.1fr 1fr auto; gap: 10px; align-items: end; margin: 12px 0 14px; }
  .ip-filters label { display: grid; gap: 4px; font-size: 12px; color: var(--text-2); }
  .ip-filters .filter-select { padding: 9px 10px; font-size: 13.5px; border-color: var(--border-strong); border-radius: 8px; }
  .ip-filters .btn { min-height: 38px; justify-content: center; }
  @media (max-width: 1000px) { .ip-filters { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
  @media (max-width: 600px) { .ip-filters { grid-template-columns: 1fr; } }
  .ip-ev-details { margin-top: 6px; font-size: 12px; color: var(--text-2); }
  .ip-ev-details summary { color: var(--primary); font-weight: 600; cursor: pointer; user-select: none; }
  .ip-ev-details ul { margin: 5px 0 0; padding-left: 18px; }
  /* Continuous Operations & Schedule View */
  .sched-banner {
    background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
    padding: 12px 16px; margin-bottom: 16px; box-shadow: var(--shadow);
    display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
  }
  .sched-banner-left { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; font-size: 13px; color: var(--text-2); }
  .sched-banner-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .sched-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; margin-bottom: 18px; }
  @media (max-width: 1050px) { .sched-grid-2 { grid-template-columns: 1fr; } }
  .sched-section {
    background: var(--surface-2); border: 1px solid var(--border); border-radius: 12px;
    padding: 15px 16px; display: flex; flex-direction: column; gap: 12px;
  }
  .sched-sec-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; }
  .sched-sec-head h3 { margin: 0; font-size: 14.5px; font-weight: 700; color: var(--text); }
  .sched-sec-head p { margin: 3px 0 0; font-size: 12px; color: var(--text-3); }
  .sched-field-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 10px; }
  .sched-field { display: flex; flex-direction: column; gap: 4px; font-size: 12px; color: var(--text-2); font-weight: 500; }
  .sched-field .search-input, .sched-field .filter-select { margin: 0; padding: 7px 10px; font-size: 13px; }
  .sched-toggle-row {
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
    padding: 8px 10px; border-radius: 8px; background: var(--surface); border: 1px solid var(--border);
  }
  .sched-toggle-row label { display: flex; align-items: center; gap: 8px; cursor: pointer; font-size: 13px; font-weight: 600; color: var(--text); }
  .sched-toggle-row input[type="checkbox"] { width: 16px; height: 16px; accent-color: var(--primary); cursor: pointer; }
  .sched-hint { font-size: 11.5px; color: var(--text-3); line-height: 1.45; }
  .sched-check-group { display: flex; flex-wrap: wrap; gap: 8px; }
  .sched-chip-chk {
    display: inline-flex; align-items: center; gap: 5px; padding: 4px 10px; border-radius: 7px;
    border: 1px solid var(--border); background: var(--surface); font-size: 12px; font-weight: 600; cursor: pointer; user-select: none;
  }
  .sched-chip-chk input { margin: 0; accent-color: var(--primary); }
  .sched-preset-bar { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; margin-top: 2px; }
  .sched-preset-btn {
    border: 1px solid var(--border); background: var(--surface); color: var(--text-2);
    padding: 2px 8px; border-radius: 6px; font-size: 11.5px; cursor: pointer;
  }
  .sched-preset-btn:hover { border-color: var(--primary); color: var(--primary); }
  .sched-log-box {
    background: #0f172a; color: #e2e8f0; border-radius: 10px; padding: 12px 14px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px;
    line-height: 1.5; max-height: 260px; overflow: auto; white-space: pre-wrap; border: 1px solid #1e293b;
  }
  .sched-progress-track { height: 8px; border-radius: 99px; background: var(--border); overflow: hidden; margin: 8px 0 6px; }
  .sched-progress-fill { height: 100%; background: linear-gradient(90deg, var(--primary), var(--teal)); transition: width 0.35s; }
  #jobLogDialog { background: var(--surface); color: var(--text); width: min(880px, calc(100vw - 24px)); max-height: 85vh; padding: 0; border: 1px solid var(--border); border-radius: 14px; }
  #jobLogDialog::backdrop { background: rgba(5, 12, 26, .6); }
  .attck-cell:disabled { cursor: default; box-shadow: none; }
  .attck-card-head { display: flex; justify-content: space-between; align-items: center; gap: 6px; }
  .attck-id { font-size: 11px; color: var(--primary); font-weight: 700; }
  .attck-name { font-size: 15px; font-weight: 700; margin: 3px 0 8px; }
  .attck-nums { display: flex; align-items: baseline; justify-content: space-between; gap: 6px; flex-wrap: wrap; font-size: 11.5px; color: var(--text-2); }
  .attck-nums strong { color: var(--text); font-size: 23px; letter-spacing: -.04em; font-variant-numeric: tabular-nums; }
  .attck-track { height: 5px; border-radius: 99px; background: var(--border); margin: 6px 0 7px; overflow: hidden; }
  .attck-track > div { height: 100%; background: var(--teal); border-radius: inherit; }
  .attck-note { margin: 10px 0 0; color: var(--text-2); font-size: 12px; }
  .attck-card-note { min-height: 1.4em; }
  .evidence-section h2 { margin: 0 0 4px; font-size: 20px; letter-spacing: -.02em; }
  .evidence-section h3 { margin: 0; font-size: 14px; }
  .evidence-group { border: 1px solid var(--border); border-radius: 12px; overflow: hidden; margin: 12px 0; }
  .evidence-group-head { padding: 12px 14px; background: var(--surface-2); display: flex; gap: 8px; justify-content: space-between; flex-wrap: wrap; align-items: center; }
  .evidence-group-head .badge { white-space: normal; }
  .evidence-context { font-size: 12px; color: var(--text-2); }
  .evidence-table { width: 100%; border-collapse: collapse; font-size: 12px; }
  .evidence-table th, .evidence-table td { padding: 9px 12px; border-bottom: 1px solid var(--border); vertical-align: top; text-align: left; }
  .evidence-table tr:last-child td { border-bottom: 0; }
  .evidence-table td:first-child { overflow-wrap: anywhere; min-width: 135px; }
  .evidence-table td:not(:first-child) { min-width: 112px; }
  .evidence-table .mono { font-size: 11.5px; }
  .evidence-misses { border-top: 1px solid var(--border); margin-top: 16px; padding-top: 12px; }
  .evidence-misses ul { color: var(--text-2); margin: 6px 0 0; padding-left: 18px; }
  @media (max-width: 800px) {
    .topbar { height: auto; min-height: 60px; flex-wrap: wrap; gap: 8px; padding: 10px 14px; }
    .nav-tabs { order: 3; display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); width: 100%; }
    .nav-tab { white-space: nowrap; padding: 6px 9px; font-size: 12px; }
    .brand-sub, .top-actions #loadedAtText { display: none; }
    .container { padding: 14px; }
    .card { padding: 14px; }
    .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
    .kpi-card { padding: 11px; }
    .kpi-val { font-size: 22px; }
  }

  /* Bar Distribution */
  .dist-row { display: flex; align-items: center; gap: 10px; margin-bottom: 10px; cursor: pointer; padding: 4px 6px; border-radius: 6px; }
  .dist-row:hover { background: var(--surface-2); }
  .dist-label { width: 145px; font-size: 12.5px; font-weight: 600; flex-shrink: 0; }
  .dist-track { flex: 1; height: 10px; background: var(--surface-2); border-radius: 99px; overflow: hidden; border: 1px solid var(--border); }
  .dist-fill { height: 100%; border-radius: 99px; transition: width 0.3s; }
  .dist-cnt { width: 58px; text-align: right; font-size: 12.5px; font-weight: 700; font-variant-numeric: tabular-nums; }

  /* Badges */
  .badge {
    display: inline-flex; align-items: center; gap: 4px;
    padding: 2px 8px; border-radius: 6px; font-size: 11.5px; font-weight: 600;
    border: 1px solid transparent; white-space: nowrap;
  }
  .b-P0 { color: var(--p0); background: var(--p0-bg); border-color: var(--p0-bd); }
  .b-P1 { color: var(--p1); background: var(--p1-bg); border-color: var(--p1-bd); }
  .b-P2 { color: var(--p2); background: var(--p2-bg); border-color: var(--p2-bd); }
  .b-P3 { color: var(--p3); background: var(--p3-bg); border-color: var(--p3-bd); }
  .b-ok { color: var(--ok); background: var(--ok-bg); border-color: rgba(5, 150, 105, 0.3); }
  .b-outbound { color: var(--purple); background: var(--purple-bg); }
  .b-inbound, .b-lateral { color: var(--primary); background: var(--primary-soft); }
  .b-device_only { color: var(--teal); background: var(--teal-bg); }
  .b-unresolved { color: var(--p1); background: var(--p1-bg); }
  .b-exhausted { color: var(--text-3); background: var(--surface-2); border-color: var(--border); }
  .b-tac { font-family: ui-monospace, Consolas, monospace; font-size: 11px; color: var(--text-2); background: var(--surface-2); border-color: var(--border); }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }

  /* Split Master-Detail Explorer */
  .split-pane {
    display: grid; grid-template-columns: 500px minmax(0, 1fr); gap: 16px;
    height: calc(100vh - 104px); min-height: 620px;
  }
  @media (max-width: 1150px) { .split-pane { grid-template-columns: 1fr; height: auto; } }
  .pane-left, .pane-right {
    background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
    box-shadow: var(--shadow); display: flex; flex-direction: column; overflow: hidden;
  }
  .filter-box { padding: 14px; border-bottom: 1px solid var(--border); background: var(--surface-2); }
  .search-input {
    width: 100%; padding: 9px 12px; border-radius: 8px; border: 1px solid var(--border-strong);
    background: var(--surface); color: var(--text); font-size: 13.5px; outline: none;
  }
  .search-input:focus { border-color: var(--primary); box-shadow: 0 0 0 3px var(--primary-soft); }
  .filter-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; margin-top: 8px; }
  .filter-select {
    width: 100%; padding: 6px 8px; border-radius: 7px; border: 1px solid var(--border);
    background: var(--surface); color: var(--text); font-size: 12px;
  }
  .filter-toggles { display: flex; align-items: center; justify-content: space-between; margin-top: 8px; font-size: 12px; color: var(--text-2); }
  .list-scroll { flex: 1; overflow-y: auto; divide-y: 1px solid var(--border); }
  .list-item {
    padding: 12px 14px; border-bottom: 1px solid var(--border); cursor: pointer; transition: background 0.12s;
  }
  .list-item:hover { background: var(--surface-2); }
  .list-item.selected, .list-item.active { background: var(--primary-soft); border-left: 3px solid var(--primary); padding-left: 11px; }
  .item-top { display: flex; align-items: center; justify-content: space-between; gap: 6px; margin-bottom: 5px; }
  .item-subj, .item-title { font-weight: 700; font-size: 14px; word-break: break-all; }
  .item-meta { font-size: 12px; color: var(--text-3); display: flex; flex-wrap: wrap; gap: 8px; margin-top: 4px; }
  .item-tags { display: flex; flex-wrap: wrap; gap: 4px; margin-top: 6px; }
  .pager {
    padding: 9px 14px; border-top: 1px solid var(--border); background: var(--surface-2);
    display: flex; align-items: center; justify-content: space-between; font-size: 12px; color: var(--text-2);
  }

  /* Reader Header & Markdown Styling */
  .reader-head {
    padding: 14px 20px; border-bottom: 1px solid var(--border); background: var(--surface-2);
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px;
  }
  .reader-body { flex: 1; overflow-y: auto; padding: 22px 28px; }
  .md-body h1 { font-size: 20px; margin: 0 0 14px; padding-bottom: 10px; border-bottom: 1px solid var(--border); }
  .md-body h2 { font-size: 16px; margin: 22px 0 10px; color: var(--text); display: flex; align-items: center; gap: 8px; }
  .md-body h2::before { content: ""; width: 4px; height: 16px; border-radius: 2px; background: var(--primary); display: inline-block; }
  .md-body h3 { font-size: 14px; margin: 16px 0 8px; }
  .md-body p, .md-body li { font-size: 13.5px; color: var(--text-2); line-height: 1.65; }
  .md-body ul { padding-left: 20px; margin: 8px 0; }
  .md-body code {
    font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
    font-size: 12.5px; background: var(--surface-2); border: 1px solid var(--border);
    padding: 1px 5px; border-radius: 4px; color: var(--text);
  }
  .md-body pre {
    background: #0f172a; color: #e2e8f0; padding: 14px; border-radius: 8px; overflow-x: auto; font-size: 12.5px;
  }
  .md-body pre code { background: none; border: none; color: inherit; padding: 0; }
  .table-wrap { overflow-x: auto; margin: 12px 0; border: 1px solid var(--border); border-radius: 8px; }
  .md-body table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  .md-body th {
    background: var(--surface-2); color: var(--text); font-weight: 700; text-align: left;
    padding: 9px 12px; border-bottom: 1px solid var(--border); white-space: nowrap;
  }
  .md-body td { padding: 8px 12px; border-bottom: 1px solid var(--border); color: var(--text-2); }
  .md-body tr:last-child td { border-bottom: none; }
  .md-body tr:hover td { background: var(--surface-2); }
  .callout {
    padding: 12px 15px; border-radius: 8px; margin: 12px 0; border-left: 4px solid var(--primary);
    background: var(--primary-soft); font-size: 13px; color: var(--text);
  }
  .callout-WARNING, .callout-CAUTION { border-left-color: var(--p1); background: var(--p1-bg); }
  .callout-IMPORTANT { border-left-color: var(--p0); background: var(--p0-bg); }
  .callout-NOTE, .callout-TIP { border-left-color: var(--teal); background: var(--teal-bg); }
  .callout-title { font-weight: 700; font-size: 12px; margin-bottom: 4px; text-transform: uppercase; letter-spacing: 0.03em; }
  .graph-img-card {
    margin: 12px 0; padding: 12px; border: 1px solid var(--border); border-radius: 10px;
    background: #fff; text-align: center;
  }
  .graph-img-card img { max-width: 100%; height: auto; cursor: zoom-in; border-radius: 6px; }
  .graph-caption { font-size: 12px; color: #64748b; margin-top: 6px; }

  /* Kill-Chain Stepper & Timeline */
  .stepper { display: flex; gap: 6px; margin: 14px 0 18px; flex-wrap: wrap; }
  .step-node {
    flex: 1; min-width: 105px; padding: 10px; border-radius: 8px; border: 1px dashed var(--border-strong);
    background: var(--surface-2); opacity: 0.45; transition: all 0.2s;
  }
  .step-node.lit {
    opacity: 1; border: 1.5px solid var(--primary); background: var(--primary-soft);
    box-shadow: 0 2px 8px rgba(37, 99, 235, 0.12);
  }
  .step-num { font-size: 10.5px; font-weight: 700; color: var(--text-3); }
  .step-node.lit .step-num { color: var(--primary); }
  .step-title { font-size: 12.5px; font-weight: 700; margin-top: 2px; }

  .tl-item {
    display: grid; grid-template-columns: 148px 82px minmax(0, 1fr); gap: 12px;
    padding: 10px 12px; border-bottom: 1px solid var(--border); align-items: center; font-size: 12.5px;
  }
  .tl-item:hover { background: var(--surface-2); }

  /* Lightbox */
  .lightbox {
    position: fixed; inset: 0; background: rgba(15, 23, 42, 0.85); z-index: 200;
    display: none; align-items: center; justify-content: center; padding: 24px; cursor: zoom-out;
  }
  .lightbox.open { display: flex; }
  .lightbox img { max-width: 96vw; max-height: 92vh; background: #fff; padding: 12px; border-radius: 10px; }
  .empty-hint { padding: 60px 20px; text-align: center; color: var(--text-3); }

  /* Super-Agent Hub Styles */
  .sa-pill-cnt {
    background: var(--p0); color: #fff; font-size: 11px; font-weight: 700;
    padding: 1px 6px; border-radius: 999px; margin-left: 4px;
  }
  .sa-msg {
    padding: 10px 13px; border-radius: 10px; margin-bottom: 10px;
    border: 1px solid var(--border); font-size: 13px; line-height: 1.55;
  }
  .sa-msg.human { background: var(--primary-soft); border-color: var(--p2-bd); margin-left: 22px; }
  .sa-msg.router { background: var(--surface-2); }
  .sa-msg.worker_thought { background: var(--purple-bg); border-color: #ddd6fe; font-size: 12.5px; }
  .sa-msg.tool_call { background: var(--surface-2); border-left: 3px solid var(--primary); font-family: ui-monospace, Consolas, monospace; font-size: 12px; }
  .sa-msg.tool_result { background: var(--teal-bg); border-left: 3px solid var(--teal); font-size: 12.5px; }
  .sa-msg.watchdog { background: var(--ok-bg); border-left: 4px solid var(--ok); font-size: 12.5px; }
  .sa-msg.watchdog.quarantined { background: var(--p0-bg); border-left-color: var(--p0); }
  .sa-chk-card {
    background: var(--p1-bg); border: 1px solid var(--p1-bd); border-radius: 10px;
    padding: 12px 14px; margin-bottom: 14px;
  }
  .sa-chip {
    display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 11.5px;
    background: var(--surface); border: 1px solid var(--border); cursor: pointer;
    color: var(--text-2); margin: 2px 4px 2px 0; transition: all .15s;
  }
  .sa-chip:hover { border-color: var(--primary); color: var(--primary); background: var(--primary-soft); }
</style>
</head>
<body>

<header class="topbar">
  <div class="brand">
    <div class="brand-badge" aria-hidden="true">
      <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
        <defs>
          <linearGradient id="nav_ps_bg" x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#1D4ED8"/>
            <stop offset="55%" stop-color="#2563EB"/>
            <stop offset="100%" stop-color="#0D9488"/>
          </linearGradient>
          <linearGradient id="nav_ps_beam" x1="32" y1="16" x2="32" y2="48" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#93C5FD"/>
            <stop offset="65%" stop-color="#5EEAD4"/>
            <stop offset="100%" stop-color="#FBBF24"/>
          </linearGradient>
        </defs>
        <path d="M32 5L54 13.5V29.5C54 43.8 44.6 54.4 32 59C19.4 54.4 10 43.8 10 29.5V13.5L32 5Z" fill="url(#nav_ps_bg)"/>
        <path d="M32 8.2L51 15.6V29.4C51 42 42.8 51.5 32 55.7C21.2 51.5 13 42 13 29.4V15.6L32 8.2Z" stroke="#FFFFFF" stroke-opacity="0.24" stroke-width="1.8"/>
        <path d="M20 20L32 32M44 20L32 32M32 16V32" stroke="#E0F2FE" stroke-width="3.2" stroke-linecap="round"/>
        <path d="M32 32V46" stroke="url(#nav_ps_beam)" stroke-width="4" stroke-linecap="round"/>
        <circle cx="20" cy="20" r="3" fill="#BAE6FD"/>
        <circle cx="32" cy="16" r="3" fill="#BAE6FD"/>
        <circle cx="44" cy="20" r="3" fill="#BAE6FD"/>
        <path d="M32 26.2L37.8 32L32 37.8L26.2 32L32 26.2Z" fill="#0F172A" stroke="#5EEAD4" stroke-width="2.6"/>
        <circle cx="32" cy="46.5" r="5.2" fill="#F59E0B" stroke="#FFFFFF" stroke-width="2.2"/>
      </svg>
    </div>
    <div>
      校园网攻击溯源与 Super-Agent 研判平台
      <span class="brand-sub">CGNAT · MITRE ATT&amp;CK</span>
    </div>
  </div>
  <nav class="nav-tabs">
    <button class="nav-tab active" onclick="switchView('overview', this)">昨日总览</button>
    <button class="nav-tab" onclick="switchView('reports', this)">昨日报告</button>
    <button class="nav-tab" onclick="switchView('chains', this)">昨日攻击链</button>
    <button class="nav-tab" id="navHistoryBtn" onclick="switchView('history', this)">历史检索</button>
    <button class="nav-tab" id="navIpClassBtn" onclick="switchView('ipclass', this)">公网 IP 分类</button>
    <button class="nav-tab" id="navScheduleBtn" onclick="switchView('schedule', this)">运行调度 <span id="schedNavDot" class="sa-pill-cnt" style="display:none; background:var(--teal);">运行中</span></button>
    <button class="nav-tab" id="navSuperAgentBtn" onclick="switchView('superagent', this)">🤖 Super-Agent 协同中枢 <span id="saPendingBadge" class="sa-pill-cnt" style="display:none;">0</span></button>
  </nav>
  <div class="top-actions">
    <span id="loadedAtText">正在加载索引…</span>
    <button class="btn" onclick="reloadData()">🔄 刷新索引</button>
    <button class="btn" onclick="toggleTheme()">🌗 主题</button>
  </div>
</header>

<main class="container">
  <!-- VIEW 1: OVERVIEW -->
  <section id="view-overview" class="view active">
    <header class="overview-heading">
      <h1>昨日安全态势</h1>
      <p id="overviewScope"></p>
    </header>
    <div id="dailyScheduleBanner" class="sched-banner" hidden></div>
    <div class="card daily-empty" id="dailyEmpty" hidden>
      <h2>昨日暂无数据</h2>
      <p id="dailyEmptyMessage"></p>
      <div class="history-tools">
        <button class="btn btn-primary" onclick="triggerManualScheduleRun('')">▶️ 立即处理昨日数据</button>
        <button class="btn" onclick="switchView('schedule', document.getElementById('navScheduleBtn'))">⚙️ 配置每日定时调度</button>
        <button class="btn" onclick="switchView('history', document.getElementById('navHistoryBtn'))">查看历史数据</button>
      </div>
    </div>
    <div id="dailySections">
    <div class="kpi-grid" id="kpiGrid"></div>

    <div class="card attck-panel">
      <div class="attck-header">
        <div>
          <h2>MITRE ATT&amp;CK 战术分布</h2>
          <p>点战术查看报告及支撑告警。同一份报告可命中多项战术。</p>
        </div>
        <div class="attck-coverage" id="attckCoverage"></div>
      </div>
      <div class="attck-grid" id="attckMatrix"></div>
      <p class="attck-note">进度条比较报告数量。关联链单列。告警可支持行为尝试，是否成功需独立证据。</p>
    </div>

    <div class="grid-2">
      <div class="card">
        <div class="card-title">
          <span>高危报告</span>
          <button class="btn" onclick="jumpToReports({tier:'P0'})">查看 P0 →</button>
        </div>
        <div id="topUrgentList"></div>
      </div>
      <div style="display:flex; flex-direction:column; gap:16px;">
        <div class="card">
          <div class="card-title"><span>风险分布</span><span class="sub">P0 紧急 → P3 常规</span></div>
          <div id="tierDist"></div>
        </div>
        <div class="card">
          <div class="card-title"><span>处置分流</span></div>
          <div id="kindDist"></div>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-title">
        <span>候选攻击链</span>
        <button class="btn" onclick="switchView('chains', document.querySelectorAll('.nav-tab')[2])">进入攻击链工作台 →</button>
      </div>
      <div id="topChainsPreview"></div>
    </div>
    </div>
  </section>

  <!-- VIEW 2: REPORTS EXPLORER -->
  <section id="view-reports" class="view">
    <div class="period-label" data-daily-period>昨日报告</div>
    <div class="split-pane">
      <div class="pane-left">
        <div class="filter-box">
          <input id="repSearch" class="search-input" placeholder="🔍 搜索 IP / 学工号账号 / MAC / 交换机端口 / CVE 或攻击名…" oninput="debounceLoadReports()" />
          <div class="filter-grid">
            <select id="repTier" class="filter-select" onchange="loadReports(1)">
              <option value="">全部风险等级</option>
              <option value="P0">P0 - 紧急(失陷/致命)</option>
              <option value="P1">P1 - 高危(利用/跳板)</option>
              <option value="P2">P2 - 中危(渗透/异常)</option>
              <option value="P3">P3 - 低危(违规/常规)</option>
            </select>
            <select id="repKind" class="filter-select" onchange="loadReports(1)">
              <option value="">全部处置目录</option>
              <option value="outbound">outbound (出向归人)</option>
              <option value="inbound">inbound (入向护资产)</option>
              <option value="device_only">device_only (定位到设备)</option>
              <option value="unresolved">unresolved (多候选待判)</option>
              <option value="exhausted">exhausted (数据源穷尽)</option>
            </select>
            <select id="repSort" class="filter-select" onchange="loadReports(1)">
              <option value="priority">排序：高危优先 (默认)</option>
              <option value="alerts">排序：告警次数最多</option>
              <option value="bytes">排序：外发流量最大</option>
              <option value="time">排序：发生时间最新</option>
            </select>
          </div>
          <div class="filter-grid" style="grid-template-columns: 1fr 1fr;">
            <select id="repTactic" class="filter-select" onchange="loadReports(1)">
              <option value="">全部 ATT&amp;CK 战术</option>
              <option value="UNMAPPED">未映射战术</option>
              <option value="TA0043">TA0043 侦察扫描</option>
              <option value="TA0007">TA0007 校内服务发现</option>
              <option value="TA0006">TA0006 凭据访问</option>
              <option value="TA0001">TA0001 初始访问</option>
              <option value="TA0002">TA0002 代码执行</option>
              <option value="TA0003">TA0003 持久化驻留</option>
              <option value="TA0011">TA0011 远控与隐蔽通道</option>
              <option value="TA0008">TA0008 横向移动</option>
              <option value="TA0010">TA0010 数据窃取</option>
              <option value="TA0040">TA0040 挖矿/拒绝服务</option>
            </select>
            <select id="repConf" class="filter-select" onchange="loadReports(1)">
              <option value="">全部归因置信度</option>
              <option value="exact">exact (精确·直连认证)</option>
              <option value="port_scoped">port_scoped (精确·NAT五元组核验)</option>
              <option value="account_only">account_only (仅账号级)</option>
              <option value="none">none (未归属)</option>
            </select>
          </div>
          <div class="filter-toggles">
            <label style="cursor:pointer;"><input type="checkbox" id="repPng" onchange="loadReports(1)" /> 仅看带溯源图(PNG)</label>
            <label style="cursor:pointer;"><input type="checkbox" id="repChain" onchange="loadReports(1)" /> 仅看关联多阶段攻击链</label>
            <a href="javascript:void(0)" onclick="resetReportFilters()" style="color:var(--primary); text-decoration:none;">重置筛选</a>
          </div>
        </div>
        <div class="list-scroll" id="repList"></div>
        <div class="pager" id="repPager"></div>
      </div>

      <div class="pane-right">
        <div class="reader-head" id="readerHead">
          <span style="color:var(--text-3);">在左侧选择任一报告以查看完整溯源链路、路径图与原始证据</span>
        </div>
        <div class="reader-body" id="readerBody">
          <div class="empty-hint">👈 点击左侧列表中的报告开始研判</div>
        </div>
      </div>
    </div>
  </section>

  <!-- VIEW 3: ATTACK CHAINS WORKBENCH -->
  <section id="view-chains" class="view">
    <div class="period-label" data-daily-period>昨日攻击链</div>
    <div class="split-pane">
      <div class="pane-left">
        <div class="filter-box">
          <input id="chainSearch" class="search-input" placeholder="🔍 搜索实体 IP / 账号 / 攻击签名（如 SilverFox, ThinkPHP, Stratum）…" oninput="debounceLoadChains()" />
          <div class="filter-grid" style="grid-template-columns: 1.3fr 1fr;">
            <select id="chainArch" class="filter-select" onchange="loadChains(1)">
              <option value="">全部攻击链定性模型</option>
              <option value="compromise_closed_loop">🚨 失陷闭环（入向利用→出向远控/穿透/挖矿）</option>
              <option value="active_post_exploitation">🔥 活跃失陷外联（校内源发起远控/挖矿/后门）</option>
              <option value="high_lethality_post">⚠️ 高危失陷信号（出向远控/后门/挖矿）</option>
              <option value="compromised_pivot">🔀 失陷跳板闭环（入向受击→对外攻击）</option>
              <option value="lateral_movement">🕸️ 校内横向移动链</option>
              <option value="inbound_implant_attempt">🛡️ 入向高危植入尝试（未见出向回连）</option>
              <option value="outbound_attacker">📡 校内源对外扫描/攻击链</option>
              <option value="multi_stage_intrusion">🎯 多阶段渗透尝试</option>
            </select>
            <select id="chainTactic" class="filter-select" onchange="loadChains(1)">
              <option value="">全部 ATT&amp;CK 阶段</option>
              <option value="TA0043">TA0043 侦察扫描</option>
              <option value="TA0007">TA0007 校内服务发现</option>
              <option value="TA0006">TA0006 凭据访问</option>
              <option value="TA0001">TA0001 初始访问</option>
              <option value="TA0002">TA0002 代码执行</option>
              <option value="TA0003">TA0003 持久化</option>
              <option value="TA0011">TA0011 远控/C2</option>
              <option value="TA0008">TA0008 横向移动</option>
              <option value="TA0010">TA0010 数据窃取</option>
              <option value="TA0040">TA0040 挖矿/影响</option>
            </select>
          </div>
        </div>
        <div class="list-scroll" id="chainList"></div>
        <div class="pager" id="chainPager"></div>
      </div>

      <div class="pane-right">
        <div class="reader-head" id="chainHead">
          <span style="color:var(--text-3);">选择左侧任一实体攻击链，查看 Kill-Chain 步进态势与攻防时间轴</span>
        </div>
        <div class="reader-body" id="chainBody">
          <div class="empty-hint">👈 点击左侧攻击链查看跨阶段还原详情</div>
        </div>
      </div>
    </div>
  </section>

  <!-- VIEW 4: SUPER-AGENT COLLABORATION HUB -->
  <section id="view-history" class="view">
    <header class="overview-heading">
      <h1>历史检索</h1>
      <p id="historyScope">正在读取归档日期…</p>
    </header>
    <div class="card">
      <div class="history-tools" aria-label="历史数据类型">
        <button class="btn btn-primary" id="historyModeReports" onclick="setHistoryMode('reports')">溯源报告</button>
        <button class="btn" id="historyModeEvents" onclick="setHistoryMode('events')">聚合告警</button>
      </div>
      <form class="history-filters" id="historyFilters" onsubmit="event.preventDefault(); loadHistory(1)">
        <label>开始日期<input class="search-input" type="date" id="historyFrom"></label>
        <label>结束日期<input class="search-input" type="date" id="historyTo"></label>
        <label>关键字<input class="search-input" id="historyQuery" maxlength="180" placeholder="IP、账号、MAC 或告警签名"></label>
        <label>等级<select class="filter-select" id="historyLevel"></select></label>
        <button class="btn btn-primary" type="submit">检索</button>
      </form>
      <div class="history-tools">
        <button class="btn" onclick="filterLastArchiveDay()" id="historyLatestButton" disabled>最近归档日</button>
        <button class="btn" onclick="resetHistoryFilters()">清除筛选</button>
      </div>
      <div id="historyResults" class="history-results table-wrap" aria-live="polite"></div>
      <div id="historyPager" class="pager"></div>
    </div>
    <dialog id="historyReportDialog" aria-labelledby="historyReportTitle">
      <div class="history-reader-head">
        <strong id="historyReportTitle">历史报告</strong>
        <div class="history-tools">
          <button class="btn" id="historyReaderMd" onclick="renderHistoryReport('md')">报告正文</button>
          <button class="btn" id="historyReaderAttck" onclick="renderHistoryReport('attck')">ATT&amp;CK 证据</button>
          <button class="btn" onclick="document.getElementById('historyReportDialog').close()">关闭</button>
        </div>
      </div>
      <div id="historyReportContent" class="reader-body"></div>
    </dialog>
  </section>

  <!-- VIEW 5: PUBLIC IP CLASSIFICATION -->
  <section id="view-ipclass" class="view">
    <header class="overview-heading">
      <h1>公网 IP 分类</h1>
      <p id="ipClassScope">正在读取在册公网地址与隧道核验结果…</p>
    </header>

    <div class="ip-kpi-grid" id="ipStatusKpis" aria-label="按核验状态筛选"></div>

    <div class="card attck-panel">
      <div class="attck-header">
        <div>
          <h2>八类公网地址分布</h2>
          <p>点击任一类别或上方核验状态卡片筛选下方地址明细，再次点击取消筛选。</p>
        </div>
        <div class="attck-coverage" id="ipActiveFilterSummary"></div>
      </div>
      <div class="ip-cat-grid" id="ipCategoryGrid" aria-label="按八类筛选"></div>
      <details class="ip-coverage">
        <summary>数据来源和核验范围</summary>
        <p>表中保留当前类别，并逐条展示隧道证据。流量和转换采用五分钟窗口，部分表取自本地分片。未命中不能证明地址闲置或链路不存在。</p>
        <ul id="ipCoverageList"></ul>
      </details>
    </div>

    <div class="card">
      <div class="card-title">
        <span>地址明细</span>
        <span class="sub">支持按 IPv4 地址、前缀或 CIDR 网段检索</span>
      </div>
      <form class="ip-filters" id="ipClassForm" onsubmit="event.preventDefault(); submitIpClassFilters()">
        <label>地址 / 网段<input class="search-input" id="ipQueryInput" aria-label="IP 地址、前缀或 CIDR" placeholder="搜索 IP、前缀或 CIDR（如 114.214.162.0/24）"></label>
        <label>当前类别<select class="filter-select" id="ipCategoryFilter" aria-label="类别" onchange="submitIpClassFilters()"><option value="">全部类别</option></select></label>
        <label>核验状态<select class="filter-select" id="ipStatusFilter" aria-label="核验状态" onchange="submitIpClassFilters()"><option value="">全部状态</option></select></label>
        <div class="history-tools">
          <button class="btn btn-primary" type="submit">检索</button>
          <button class="btn" type="button" onclick="resetIpClassFilters()">清除筛选</button>
        </div>
      </form>
      <div id="ipClassResults" class="history-results table-wrap" aria-live="polite"></div>
      <div id="ipClassPager" class="pager"></div>
    </div>
  </section>

  <!-- VIEW 6: CONTINUOUS DAILY OPERATIONS & SCHEDULING -->
  <section id="view-schedule" class="view">
    <header class="overview-heading">
      <h1>连续运行与定时调度</h1>
      <p id="schedScopeSubtitle">正在同步北京时间调度时钟、数据源状态与每日运行台账…</p>
    </header>

    <div class="ip-kpi-grid" id="schedKpiGrid" aria-label="连续运行核心指标"></div>

    <!-- Live Control & Job Monitor -->
    <div class="card" style="margin-bottom: 18px;">
      <div class="card-title">
        <span>⚡ 批次运行操控与实时进度台</span>
        <span class="sub" id="schedLiveStatusSub">子进程隔离执行 · 支持平滑中断与租约自动回收</span>
      </div>
      <div style="display:flex; justify-content:space-between; align-items:center; gap:10px; flex-wrap:wrap;">
        <div class="history-tools">
          <button class="btn btn-primary" id="btnRunYesterday" onclick="triggerManualScheduleRun('')">▶️ 立即处理昨日数据</button>
          <div style="display:inline-flex; align-items:center; gap:6px;">
            <input type="date" id="schedManualDate" class="search-input" style="width:152px; padding:6px 10px; margin:0;" aria-label="指定补跑日期" />
            <button class="btn" id="btnRunCustomDate" onclick="triggerCustomDateRun()">📅 指定日期补跑</button>
          </div>
          <button class="btn" id="btnCancelJob" onclick="cancelScheduleRun()" style="display:none; color:var(--p0); border-color:var(--p0-bd); background:var(--p0-bg);">⏹️ 终止当前批次</button>
        </div>
        <div class="history-tools">
          <button class="btn" id="btnProbeSources" onclick="runSchedulePreflight()">🩺 立即探活三路数据源</button>
          <button class="btn" id="btnSyncSaManual" onclick="manualSyncSaForDay()">🤖 同步选定日期至 Super-Agent</button>
        </div>
      </div>

      <div id="schedPreflightStrip" style="margin-top:12px;" hidden></div>

      <div id="schedActiveJobBox" style="margin-top:14px;" hidden>
        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; font-size:13px;">
          <div id="schedActiveJobTitle"></div>
          <div id="schedActiveJobMeta" class="mono" style="font-size:12px; color:var(--text-2);"></div>
        </div>
        <div class="sched-progress-track"><div class="sched-progress-fill" id="schedActiveProgressBar" style="width:0%"></div></div>
        <details id="schedLiveLogDetails" open style="margin-top:8px;">
          <summary style="cursor:pointer; font-size:12.5px; font-weight:600; color:var(--primary); margin-bottom:6px;">查看主控终端实时输出日志</summary>
          <div class="sched-log-box" id="schedLiveLogBox">正在等待日志输出…</div>
        </details>
      </div>
    </div>

    <!-- 4-Module Configuration Form -->
    <div class="card" style="margin-bottom: 18px;">
      <div class="card-title">
        <div>
          <span>🛠️ 连续按天生产运行策略配置</span>
          <span class="sub" style="margin-left:8px;" id="schedCfgUpdatedText"></span>
        </div>
        <div class="history-tools">
          <span id="schedSaveFeedback" style="font-size:12.5px; font-weight:600;"></span>
          <button class="btn" type="button" onclick="resetScheduleDefaults()">↺ 恢复推荐默认</button>
          <button class="btn btn-primary" type="button" id="btnSaveSchedCfg" onclick="saveScheduleConfig()">💾 保存配置并立即生效</button>
        </div>
      </div>

      <div class="sched-grid-2">
        <!-- Section 1: Daily Trigger & Midnight Settling -->
        <div class="sched-section">
          <div class="sched-sec-head">
            <div>
              <h3>① 每日定时调度与跨零点落盘缓冲</h3>
              <p>每天固定时刻（北京时间 UTC+8）自动拉取并分析前一日（T-1）全天告警</p>
            </div>
            <span class="badge b-P2">T-1 日切</span>
          </div>
          <div class="sched-toggle-row">
            <label><input type="checkbox" id="scEnabled" /> 启用每日定时自动处理（后台守护调度）</label>
            <span class="badge" id="scEnabledBadge">未启用</span>
          </div>
          <div class="sched-field-grid">
            <div class="sched-field">
              <span>每日自动启动时刻（北京时间）</span>
              <input type="time" id="scRunTime" class="search-input mono" value="02:30" />
              <div class="sched-preset-bar">
                <span class="sched-hint">推荐预设：</span>
                <button type="button" class="sched-preset-btn" onclick="setSchedTimePreset('02:00')">02:00</button>
                <button type="button" class="sched-preset-btn" onclick="setSchedTimePreset('02:30')">02:30 (推荐)</button>
                <button type="button" class="sched-preset-btn" onclick="setSchedTimePreset('03:30')">03:30</button>
                <button type="button" class="sched-preset-btn" onclick="setSchedTimePreset('04:30')">04:30</button>
              </div>
            </div>
            <div class="sched-field">
              <span>启动前数据源探活护栏</span>
              <select id="scPreflightMode" class="filter-select">
                <option value="strict">强制探活（日志库/认证库断连则熔断不空跑）</option>
                <option value="skip">跳过探活（维护期允许降级运行）</option>
              </select>
            </div>
          </div>
          <div class="sched-hint">
            💡 <b>落盘缓冲说明</b>：跨零点活跃的 NAT 会话流表及每 90 分钟轮询一次的交换机 VLAN / LLDP / 聚合口慢表通常在 <code>01:30 ~ 02:15</code> 完成前一日末轮同步，建议设在 <b>02:00 之后</b>以避免晚间边界告警漏失证据。
          </div>
          <div class="sched-toggle-row">
            <label><input type="checkbox" id="scRetryOutage" /> 数据源断流/隧道抖动时当日自动重试</label>
          </div>
          <div class="sched-field-grid">
            <label class="sched-field">重试等待间隔（分钟）<input type="number" id="scRetryInterval" class="search-input mono" min="1" max="360" value="30" /></label>
            <label class="sched-field">当日最大自动重试次数<input type="number" id="scMaxRetries" class="search-input mono" min="0" max="12" value="4" /></label>
          </div>
        </div>

        <!-- Section 2: Missed-Day Catch-up & Execution Quotas -->
        <div class="sched-section">
          <div class="sched-sec-head">
            <div>
              <h3>② 漏跑自动回补与每日运行配额</h3>
              <p>机器重启或维护恢复后按时间序自动回补缺口日期，并控制并发与收敛边界</p>
            </div>
            <span class="badge b-device_only">容错与配额</span>
          </div>
          <div class="sched-toggle-row">
            <label><input type="checkbox" id="scCatchupEnabled" /> 开启停机漏跑自动回补（按由旧到新顺序补齐）</label>
          </div>
          <div class="sched-field-grid">
            <label class="sched-field">最大自动回补天数（1~30 天）<input type="number" id="scCatchupDays" class="search-input mono" min="1" max="30" value="3" /></label>
            <label class="sched-field">每日运行模式
              <select id="scUntilDone" class="filter-select">
                <option value="1">全量收敛（--until-done 跑到当日无待处理）</option>
                <option value="0">单批定额（仅跑单轮 Top 高危事件）</option>
              </select>
            </label>
          </div>
          <div class="sched-field-grid">
            <label class="sched-field">单轮取数批大小（条）<input type="number" id="scBatchLimit" class="search-input mono" min="1" max="5000" value="50" /></label>
            <label class="sched-field">并发 Worker 线程数<input type="number" id="scConcurrency" class="search-input mono" min="1" max="32" value="4" /></label>
            <label class="sched-field">单日最长运行限时（分钟）<input type="number" id="scMaxMinutes" class="search-input mono" min="5" max="1440" value="240" /></label>
          </div>
          <div class="sched-field">
            <span>日常处理告警等级范围（全不选 = 处理全部等级）</span>
            <div class="sched-check-group" id="scSevGroup">
              <label class="sched-chip-chk"><input type="checkbox" value="CRITICAL" /> CRITICAL</label>
              <label class="sched-chip-chk"><input type="checkbox" value="HIGH" /> HIGH</label>
              <label class="sched-chip-chk"><input type="checkbox" value="MEDIUM" /> MEDIUM</label>
              <label class="sched-chip-chk"><input type="checkbox" value="LOW" /> LOW</label>
            </div>
          </div>
          <div class="sched-field">
            <span>日常处理事件类别范围（全不选 = 处理全部类别）</span>
            <div class="sched-check-group" id="scCatGroup">
              <label class="sched-chip-chk"><input type="checkbox" value="intrusion" /> 入侵攻击 (intrusion)</label>
              <label class="sched-chip-chk"><input type="checkbox" value="misuse" /> 违规外联 (misuse)</label>
              <label class="sched-chip-chk"><input type="checkbox" value="other" /> 其他 (other)</label>
            </div>
          </div>
          <div class="sched-field-grid">
            <div class="sched-toggle-row">
              <label><input type="checkbox" id="scVerifyClaims" /> 收尾执行时刻级 NAT 认领复核</label>
            </div>
            <div class="sched-toggle-row">
              <label><input type="checkbox" id="scGraphEnabled" /> 自动渲染高危溯源图 (≥ <input type="number" id="scGraphMinScore" class="search-input mono" style="width:62px; display:inline-block; padding:2px 6px;" min="0" max="300" value="60" /> 分)</label>
            </div>
          </div>
        </div>

        <!-- Section 3: Date-Partitioned Archiving & Retention -->
        <div class="sched-section">
          <div class="sched-sec-head">
            <div>
              <h3>③ 按日期分目录归档与保留期治理</h3>
              <p>防止长期运行后单目录堆积数十万份文件及每日认领清单相互覆盖</p>
            </div>
            <span class="badge b-inbound">存储治理</span>
          </div>
          <div class="sched-toggle-row">
            <label><input type="checkbox" id="scPartitionByDate" /> 新产出报告按 <code>YYYY-MM-DD/&lt;类别&gt;/</code> 分目录归档（兼容既有平铺报告）</label>
          </div>
          <div class="sched-toggle-row">
            <label><input type="checkbox" id="scRetentionEnabled" /> 每日批处理后自动清理超期报告与历史状态行</label>
          </div>
          <div class="sched-field-grid">
            <label class="sched-field">报告与溯源图保留天数（≥7 天）<input type="number" id="scReportRetDays" class="search-input mono" min="7" max="3650" value="90" /></label>
            <label class="sched-field">状态库历史事件保留天数（≥14 天）<input type="number" id="scStateRetDays" class="search-input mono" min="14" max="3650" value="180" /></label>
          </div>
          <div class="sched-hint">
            🛡️ <b>安全豁免护栏</b>：自动清理严格豁免所有处于 <code>needs_human</code>（待人工复核）状态的事件，以及未结单 Super-Agent 高危工单所关联的溯源报告。
          </div>
          <div class="history-tools">
            <button type="button" class="btn" onclick="previewScheduleRetention()">🔍 预览当前可清理空间</button>
            <button type="button" class="btn" onclick="applyScheduleRetention()">🧹 立即清理超期归档</button>
            <span id="schedRetentionResult" style="font-size:12px; color:var(--text-2);"></span>
          </div>
        </div>

        <!-- Section 4: Post-Batch Linkage & Super-Agent Incremental Sync -->
        <div class="sched-section">
          <div class="sched-sec-head">
            <div>
              <h3>④ 批处理后平台索引与 Super-Agent 联动</h3>
              <p>每日批处理收敛后自动刷新昨日态势，并将新发失陷链增量推送至智能体工单池</p>
            </div>
            <span class="badge b-outbound">智能体协同</span>
          </div>
          <div class="sched-toggle-row">
            <label><input type="checkbox" id="scAutoReload" /> 批处理完成后自动刷新平台内存检索索引</label>
          </div>
          <div class="sched-toggle-row">
            <label><input type="checkbox" id="scAutoSyncSa" /> 自动将当日高危攻击链与待深挖案卷同步至 Super-Agent 工单池</label>
          </div>
          <div class="sched-field-grid">
            <label class="sched-field">自动立案最低风险等级
              <select id="scSaMinTier" class="filter-select">
                <option value="P1">P0 紧急 + P1 高危（失陷链 + 高危未归人）</option>
                <option value="P0">仅 P0 紧急（跨阶段失陷闭环）</option>
              </select>
            </label>
            <label class="sched-field">单日最多新建工单数（1~50）<input type="number" id="scSaMaxTickets" class="search-input mono" min="1" max="50" value="12" /></label>
          </div>
          <div class="sched-hint">
            🔗 <b>跨日持续追踪</b>：若同一实名账号或校内服务器在连续多日均触发高危攻击链，系统会自动复用并唤醒其既有实体工单追加跨日时间轴，不制造重复碎片工单。
          </div>
        </div>
      </div>
    </div>

    <!-- Job Run History Table -->
    <div class="card">
      <div class="card-title">
        <span>📋 每日批处理运行台账（最近 25 次）</span>
        <button class="btn" onclick="loadSchedulePage(false)">🔄 刷新台账</button>
      </div>
      <div id="schedRunsTableWrap" class="table-wrap"></div>
    </div>

    <dialog id="jobLogDialog" aria-labelledby="jobLogDialogTitle">
      <div class="history-reader-head">
        <strong id="jobLogDialogTitle">批次运行日志详情</strong>
        <button class="btn" onclick="document.getElementById('jobLogDialog').close()">关闭</button>
      </div>
      <div style="padding:16px 18px;">
        <div id="jobLogMeta" style="font-size:12.5px; color:var(--text-2); margin-bottom:10px;"></div>
        <div class="sched-log-box" id="jobLogContent" style="max-height:58vh;"></div>
      </div>
    </dialog>
  </section>

  <section id="view-superagent" class="view">
    <div class="card" style="margin-bottom: 14px; padding: 14px 18px;">
      <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
        <div>
          <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
            <strong style="font-size:15px;">🤖 DeepSeek Super-Agent 架构运行态（Router · Isolated Ticket Worker · EnvDiscovery · Out-of-Loop Watchdog）</strong>
            <span class="badge b-P2" id="saEngineBadge">正在检测引擎…</span>
          </div>
          <div id="saFunnelSummary" style="font-size:12.5px; color:var(--text-3); margin-top:4px;">
            正在同步注意力压缩漏斗与环外 Watchdog 核验账本…
          </div>
        </div>
        <div style="display:flex; gap:8px; flex-wrap:wrap;">
          <button class="btn btn-primary" id="btnEnvDiscover" onclick="runEnvDiscovery()">🧭 运行环境自主探测 (EnvAgent)</button>
          <button class="btn" onclick="setSaRightTab('env')">🗺️ 环境画像与 Watchdog 护栏</button>
          <button class="btn" onclick="toggleLlmConfigBox()">⚙️ 切换/配置 LLM 密钥</button>
        </div>
      </div>

      <div id="llmConfigBox" style="display:none; margin-top:12px; padding-top:12px; border-top:1px dashed var(--border);">
        <div style="display:grid; grid-template-columns: 1.4fr 1fr 1.6fr auto; gap:8px; align-items:center;">
          <input id="cfgBaseUrl" class="search-input" style="margin:0;" placeholder="OpenAI 兼容 Base URL（例如 https://api.llm.ustc.edu.cn/v1/）" />
          <input id="cfgModel" class="search-input" style="margin:0;" placeholder="模型名称 (如 deepseek-flash-2)" />
          <input id="cfgApiKey" type="password" class="search-input" style="margin:0;" placeholder="模型服务 API Key" />
          <button class="btn btn-primary" onclick="saveLlmConfig()">保存生效</button>
        </div>
        <p style="color:var(--text-3); font-size:12.5px; margin:8px 0 0;">配置在当前网页服务进程内生效。启用 Harness 时，工单研判会使用这里保存的模型服务。</p>
      </div>
    </div>

    <div class="split-pane" style="height: calc(100vh - 210px);">
      <!-- Left: Router Chat + Subscribed Entity Tickets -->
      <div class="pane-left" style="display:flex; flex-direction:column;">
        <div style="padding:12px; border-bottom:1px solid var(--border); background:var(--surface-2);">
          <div style="font-size:12.5px; font-weight:700; margin-bottom:6px; display:flex; justify-content:space-between;">
            <span>💬 Router 全局协调窗口（自然语言派单 / 态势问答）</span>
            <span style="color:var(--text-3); font-weight:400;">单窗口低打扰交互</span>
          </div>
          <div style="margin-bottom:6px;">
            <span class="sa-chip" onclick="quickAskRouter('深挖 202.38.64.1 的攻击链与交换机物理端口')">🔥 深挖 202.38.64.1 闭环</span>
            <span class="sa-chip" onclick="quickAskRouter('追查 114.214.181.240 在 2026-11-02 12:13 的 BRAS 拨号会话')">📡 追查 BRAS 114.214.181.240</span>
            <span class="sa-chip" onclick="quickAskRouter('探测环境并汇报数据源断流状态')">🧭 探测环境与断流诊断</span>
          </div>
          <div style="display:flex; gap:6px;">
            <input id="routerInput" class="search-input" style="margin:0;" placeholder="向 Router 下达溯源指令，例如：排查 202.38.95.82…" onkeydown="if(event.key==='Enter')sendRouterChat()" />
            <button class="btn btn-primary" id="btnRouterSend" onclick="sendRouterChat()">发送</button>
          </div>
          <div id="routerLatestReply" style="max-height:145px; overflow:auto; margin-top:8px; font-size:12px;"></div>
        </div>

        <div style="padding:8px 12px; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; align-items:center;">
          <strong style="font-size:12.5px;">🎫 实体订阅工单池（Entity Tickets）</strong>
          <select id="saTicketFilter" class="filter-select" style="width:auto; padding:3px 8px;" onchange="loadSuperAgent()">
            <option value="">全部状态</option>
            <option value="awaiting_human">⏳ 待人工拍板</option>
            <option value="open">📂 活跃观察中</option>
            <option value="resolved">✅ 已闭环</option>
            <option value="quarantined">🛑 Watchdog 隔离</option>
          </select>
        </div>
        <div class="list-scroll" id="saTicketList"></div>
      </div>

      <!-- Right: Ticket Worker Session Trace + Checkpoints OR Environment & Watchdog -->
      <div class="pane-right">
        <div class="reader-head" id="saRightHead">
          <div style="display:flex; align-items:center; gap:8px;">
            <strong id="saInspectorTitle">工单沙箱详情与工具回执链</strong>
          </div>
          <div style="display:flex; gap:6px;">
            <button class="btn btn-primary" id="tabBtnTicket" onclick="setSaRightTab('ticket')">🕵️ 工单推理轨迹与拍板</button>
            <button class="btn" id="tabBtnEnv" onclick="setSaRightTab('env')">🗺️ 环境画像 &amp; Watchdog 护栏</button>
          </div>
        </div>
        <div class="reader-body" id="saRightBody">
          <div class="empty-hint">👈 选择左侧工单查看隔离 Worker 的多步工具调用轨迹、证据回执与人工契约审批</div>
        </div>
        <div id="saTicketReplyBar" style="display:none; padding:10px 16px; border-top:1px solid var(--border); background:var(--surface-2); gap:8px;">
          <input id="ticketThreadInput" class="search-input" style="margin:0; flex:1;" placeholder="在此工单线程内直接向专属 Worker 追加指令（无需再绕全局 Router）…" onkeydown="if(event.key==='Enter')sendTicketReply()" />
          <button class="btn btn-primary" onclick="sendTicketReply()">直达 Worker 执行</button>
        </div>
      </div>
    </div>
  </section>
</main>

<div id="lightbox" class="lightbox" onclick="this.classList.remove('open')">
  <img id="lightboxImg" src="" alt="溯源图放大预览" />
</div>

<script>
let currentReport = null;
let currentReaderMode = 'md';
let currentChainList = [];
let repTimer = null, chainTimer = null;
let reportListRequest = 0, reportDetailRequest = 0, chainListRequest = 0;
let dailyDate = '';
let historyMode = 'reports', historyReport = null, historyLatest = '';
let historyRequest = 0, historyDetailRequest = 0;
let ipClassSearch = '', ipClassCategory = '', ipClassStatus = '', ipClassPage = 1;
let ipClassLoaded = false, ipClassLastKey = '', ipClassRequest = 0;

const KIND_LABELS = {
  outbound: '出向归人 (outbound)',
  inbound: '入向护资产 (inbound)',
  device_only: '定位到设备 (device_only)',
  unresolved: '多候选待判 (unresolved)',
  exhausted: '数据源穷尽 (exhausted)',
};

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

/* Safe serializer for inline HTML event-handler JS arguments (prevents entity-decoded quote escape / DOM XSS) */
function jsArg(v) {
  return esc(JSON.stringify(v ?? ''));
}

function fmtBytes(n) {
  n = Number(n || 0);
  if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GB';
  if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
  if (n >= 1024) return (n / 1024).toFixed(1) + ' KB';
  return n + ' B';
}

function toggleTheme() {
  const cur = document.documentElement.getAttribute('data-theme');
  const next = cur === 'dark' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', next);
  localStorage.setItem('agy_soc_theme', next);
}
if (localStorage.getItem('agy_soc_theme') === 'dark') {
  document.documentElement.setAttribute('data-theme', 'dark');
}

function switchView(name, btn, autoLoad = true, pushHistory = true) {
  const target = name === 'history' ? '/history'
    : (name === 'ipclass' ? ipClassBuildUrl()
    : (name === 'schedule' ? '/schedule' : '/'));
  if (pushHistory && (location.pathname + location.search) !== target) {
    history.pushState(null, '', target);
  }
  document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
  document.getElementById('view-' + name).classList.add('active');
  document.querySelectorAll('.nav-tab').forEach(b => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  if (autoLoad && name === 'reports' && !document.getElementById('repList').innerHTML) loadReports(1);
  if (autoLoad && name === 'chains' && !document.getElementById('chainList').innerHTML) loadChains(1);
  if (name === 'superagent') loadSuperAgent();
  if (name === 'history') loadHistoryPage();
  if (autoLoad && name === 'ipclass') loadIpClassPage();
  if (autoLoad && name === 'schedule') loadSchedulePage(true);
}

function openLightbox(src) {
  document.getElementById('lightboxImg').src = src;
  document.getElementById('lightbox').classList.add('open');
}

/* Lightweight GFM Markdown + Callout + Image Renderer */
function renderMarkdown(md, reportId) {
  if (!md) return '<div class="empty-hint">暂无内容</div>';
  const dirPrefix = reportId && reportId.includes('/') ? reportId.substring(0, reportId.lastIndexOf('/') + 1) : '';
  const lines = md.replace(/\r\n/g, '\n').split('\n');
  let html = '';
  let i = 0;

  function inlineFmt(text) {
    const rawStr = String(text ?? '');
    let s = esc(rawStr);
    s = s.replace(/!\[([^\]]*)\]\(([^)]+)\)/g, (_, alt, rawSrc) => {
      const decodedSrc = String(rawSrc || '').trim();
      if (!/^[a-zA-Z0-9_./-]+$/.test(decodedSrc) || decodedSrc.includes('..')) {
        return `<code>[图片已屏蔽: ${alt}]</code>`;
      }
      const cleanSrc = '/api/asset/' + encodeURI(dirPrefix + decodedSrc);
      return `<div class="graph-img-card"><img src="${esc(cleanSrc)}" alt="${alt}" onclick="openLightbox(${jsArg(cleanSrc)})" /><div class="graph-caption">🔍 ${alt || '攻击溯源路径图'}（点击图片放大检视）</div></div>`;
    });
    s = s.replace(/`([^`]+)`/g, '<code>$1</code>');
    s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
    s = s.replace(/\*([^*]+)\*/g, '<em>$1</em>');
    return s;
  }

  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) { i++; continue; }

    // Fenced code block
    if (line.trim().startsWith('```')) {
      i++;
      let buf = [];
      while (i < lines.length && !lines[i].trim().startsWith('```')) {
        buf.push(esc(lines[i]));
        i++;
      }
      i++;
      html += `<pre><code>${buf.join('\n')}</code></pre>`;
      continue;
    }

    // Table
    if (line.trim().startsWith('|') && i + 1 < lines.length && lines[i + 1].includes('---')) {
      const parseCells = row => row.trim().replace(/^\||\|$/g, '').split(/(?<!\\)\|/).map(c => c.replace(/\\\|/g, '|').trim());
      const headers = parseCells(line);
      i += 2;
      let rows = [];
      while (i < lines.length && lines[i].trim().startsWith('|')) {
        rows.push(parseCells(lines[i]));
        i++;
      }
      html += '<div class="table-wrap"><table><thead><tr>' + headers.map(h => `<th>${inlineFmt(h)}</th>`).join('') + '</tr></thead><tbody>';
      rows.forEach(r => {
        html += '<tr>' + headers.map((_, idx) => `<td>${inlineFmt(r[idx] ?? '')}</td>`).join('') + '</tr>';
      });
      html += '</tbody></table></div>';
      continue;
    }

    // Blockquote / GitHub Alert Callout
    if (line.trim().startsWith('>')) {
      let qLines = [];
      while (i < lines.length && lines[i].trim().startsWith('>')) {
        qLines.push(lines[i].trim().replace(/^>\s?/, ''));
        i++;
      }
      const m = qLines[0] && qLines[0].match(/^\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*(.*)/i);
      if (m) {
        const kind = m[1].toUpperCase();
        const rest = [m[2], ...qLines.slice(1)].filter(Boolean).map(inlineFmt).join('<br/>');
        html += `<div class="callout callout-${kind}"><div class="callout-title">${kind}</div><div>${rest}</div></div>`;
      } else {
        html += `<div class="callout"><div>${qLines.map(inlineFmt).join('<br/>')}</div></div>`;
      }
      continue;
    }

    // Headings & HR
    if (/^---+$/.test(line.trim())) { html += '<hr style="border:none;border-top:1px solid var(--border);margin:18px 0;"/>'; i++; continue; }
    const hm = line.match(/^(#{1,3})\s+(.*)/);
    if (hm) {
      const lvl = hm[1].length;
      html += `<h${lvl}>${inlineFmt(hm[2])}</h${lvl}>`;
      i++; continue;
    }

    // Bullet list
    if (/^\s*[-*]\s+/.test(line)) {
      html += '<ul>';
      while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
        html += `<li>${inlineFmt(lines[i].replace(/^\s*[-*]\s+/, ''))}</li>`;
        i++;
      }
      html += '</ul>';
      continue;
    }

    html += `<p>${inlineFmt(line)}</p>`;
    i++;
  }
  return `<div class="md-body">${html}</div>`;
}

async function loadOverview() {
  const res = await fetch('/api/overview');
  const data = await res.json();
  const s = data.stats;
  dailyDate = data.alert_date;
  document.querySelectorAll('[data-daily-period]').forEach(el => { el.textContent = `北京时间 ${dailyDate} · 昨日研判`; });
  document.getElementById('loadedAtText').textContent = `索引更新于 ${data.loaded_at} (${s.index_ms}ms)`;
  document.getElementById('overviewScope').textContent = `北京时间 ${dailyDate}`;
  renderDailyScheduleBanner(data.schedule, dailyDate);
  const available = Boolean(s.db.total_events || s.report_total || s.chain_total);
  document.getElementById('dailyEmpty').hidden = available;
  document.getElementById('dailySections').hidden = !available;
  if (!available) {
    const sc = data.schedule || {};
    const cfg = sc.config || {};
    const latestDone = sc.latest_completed_date ? `（最近已完成归档日为 ${sc.latest_completed_date}）` : '';
    const schedNote = sc.running_job
      ? `正在执行 ${sc.running_job.alert_date} 批次任务，完成后将自动呈现。`
      : (cfg.enabled
          ? `已配置每日北京时间 ${cfg.run_time} 自动启动处理。您也可以点击下方「立即处理昨日数据」手工启动。`
          : `当前尚未启用每日自动定时调度，您可以立即手工启动或配置每日自动处理时间。`);
    document.getElementById('dailyEmptyMessage').textContent = `${dailyDate} 尚无已入库的告警或报告${latestDone}。${schedNote}`;
    return;
  }

  const kpis = [
    { label: '聚合告警', val: (s.db.total_events || 0).toLocaleString(), sub: `已处理 ${(s.db.done_events || 0).toLocaleString()} · 待处理 ${(s.db.pending_events || 0).toLocaleString()}` },
    { label: '溯源报告', val: s.report_total.toLocaleString(), sub: `附溯源图 ${s.png_total} 份` },
    { label: 'P0 / P1 高危报告', val: `${s.by_tier.P0} / ${s.by_tier.P1}`, sub: '紧急 / 高危', color: 'var(--p0)' },
    { label: '候选攻击链', val: s.chain_total.toLocaleString(), sub: `闭环、驻留或跳板候选 ${s.closed_loop_chains} 条`, color: 'var(--purple)' },
    { label: '被关联认领', val: (s.db.related_claimed || 0).toLocaleString(), sub: '已计入既有报告的告警', color: 'var(--ok)' },
    { label: '待人工复核', val: (s.db.needs_human || 0).toLocaleString(), sub: '需要移交的告警' },
  ];
  document.getElementById('kpiGrid').innerHTML = kpis.map(k => `
    <div class="kpi-card">
      <div class="kpi-label">${esc(k.label)}</div>
      <div class="kpi-val" style="${k.color ? 'color:' + k.color : ''}">${esc(k.val)}</div>
      <div class="kpi-sub">${esc(k.sub)}</div>
    </div>
  `).join('');

  const mapped = s.report_total - s.attck_unmapped_reports;
  document.getElementById('attckCoverage').innerHTML = `
    <span>有映射 <b>${mapped.toLocaleString()}</b> 份</span>
    <button class="btn" onclick="jumpToReports({tactic:'UNMAPPED'})">未映射 ${s.attck_unmapped_reports.toLocaleString()} 份</button>`;
  const activeTactics = s.attck_matrix.filter(t => t.reports || t.chains);
  const maxTac = Math.max(1, ...activeTactics.map(t => t.reports));
  document.getElementById('attckMatrix').innerHTML = activeTactics.map(t => {
    const pct = Math.round(t.reports / maxTac * 100);
    return `
      <button type="button" class="attck-cell" data-tactic="${esc(t.tactic_id)}" onclick="${t.reports ? `jumpToReports({tactic:${jsArg(t.tactic_id)}})` : `jumpToChainsByTactic(${jsArg(t.tactic_id)})`}">
        <div class="attck-card-head">
          <span class="attck-id mono">${esc(t.tactic_id)}</span>
          <span aria-hidden="true">↗</span>
        </div>
        <div class="attck-name">${esc(t.name)}</div>
        <div>
          <div class="attck-nums"><span><strong>${t.reports.toLocaleString()}</strong> 份报告</span><span>${t.chains.toLocaleString()} 条关联链</span></div>
          <div class="attck-track" aria-hidden="true"><div style="width:${pct}%"></div></div>
          <div class="attck-card-note evidence-context">${t.tactic_only_reports ? `${t.tactic_only_reports.toLocaleString()} 份仅映射到战术` : (!t.reports ? '查看关联链' : '')}</div>
        </div>
      </button>
    `;
  }).join('') || '<p class="attck-note">当前索引没有可呈现的战术映射。</p>';

  // Tier Dist
  const tierColors = { P0: 'var(--p0)', P1: 'var(--p1)', P2: 'var(--p2)', P3: 'var(--p3)' };
  const tierNames = { P0: 'P0 紧急 (失陷/致命)', P1: 'P1 高危 (利用/跳板)', P2: 'P2 中危 (渗透/异常)', P3: 'P3 低危 (违规/常规)' };
  const totR = Math.max(1, s.report_total);
  document.getElementById('tierDist').innerHTML = ['P0','P1','P2','P3'].map(t => {
    const c = s.by_tier[t] || 0;
    return `
      <div class="dist-row" onclick="jumpToReports({tier:'${t}'})">
        <div class="dist-label"><span class="badge b-${t}">${t}</span> ${esc(tierNames[t].slice(3))}</div>
        <div class="dist-track"><div class="dist-fill" style="width:${(c/totR*100).toFixed(1)}%; background:${tierColors[t]}"></div></div>
        <div class="dist-cnt">${c} 份</div>
      </div>`;
  }).join('');

  // Kind Dist
  const kindColors = { inbound: '#2563eb', outbound: '#7c3aed', unresolved: '#ea580c', device_only: '#0d9488', exhausted: '#64748b' };
  document.getElementById('kindDist').innerHTML = ['outbound','inbound','unresolved','device_only','exhausted'].map(k => {
    const c = s.by_kind[k] || 0;
    return `
      <div class="dist-row" onclick="jumpToReports({kind:'${k}'})">
        <div class="dist-label">${esc(KIND_LABELS[k] || k)}</div>
        <div class="dist-track"><div class="dist-fill" style="width:${(c/totR*100).toFixed(1)}%; background:${kindColors[k]}"></div></div>
        <div class="dist-cnt">${c} 份</div>
      </div>`;
  }).join('');

  // Top Urgent Reports
  document.getElementById('topUrgentList').innerHTML = data.top_reports.map(r => `
    <div class="list-item" onclick="openReportFromOverview(${jsArg(r.id)})">
      <div class="item-top">
        <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
          <span class="badge b-${r.priority_short}">${r.priority_short} · ${r.priority_score}分</span>
          <span class="badge b-${r.kind}">${r.kind}</span>
          <span class="item-subj mono">${esc(r.subject)}</span>
          ${r.victim_user ? `<span class="badge b-outbound">👤 ${esc(r.victim_user)}</span>` : ''}
        </div>
        <span style="font-size:12px;color:var(--text-3);">${esc(r.alert_time)}</span>
      </div>
      <div class="item-meta">
        <span>原因：${esc((r.priority_reasons || []).join(' · '))}</span>
        ${r.has_png ? '<span>🖼️ 含溯源图</span>' : ''}
      </div>
    </div>
  `).join('');

  // Top Chains Preview
  document.getElementById('topChainsPreview').innerHTML = '<div class="table-wrap"><table style="width:100%;border-collapse:collapse;font-size:13px;"><thead><tr style="background:var(--surface-2);text-align:left;"><th style="padding:10px;">链风险分</th><th>校内实体</th><th>攻击链定性</th><th>ATT&amp;CK 杀伤链路径</th><th>事件/告警数</th><th>操作</th></tr></thead><tbody>' +
    data.top_chains.map(c => `
      <tr style="border-bottom:1px solid var(--border);">
        <td style="padding:10px;"><span class="badge b-${c.chain_score >= 600 ? 'P0' : 'P1'}">${c.chain_score} 分 · ${esc(c.top_severity)}</span></td>
        <td class="mono" style="font-weight:700;">${esc(c.entity_type)}:${esc(c.entity)}</td>
        <td><strong>${esc(c.archetype_label)}</strong></td>
        <td>${(c.tactics || []).map(t => `<span class="badge b-tac" style="margin:1px;">${t.tactic_id} ${esc(t.tactic_cn)}</span>`).join(' → ')}</td>
        <td>${c.event_count} 事件 / ${c.raw_hit_count} 次</td>
        <td><button class="btn" onclick="openChainFromOverview(${jsArg(c.chain_id)})">查看攻击链</button></td>
      </tr>
    `).join('') + '</tbody></table></div>';
}

function jumpToReports(opts) {
  resetReportFilters(false);
  if (opts.tier) document.getElementById('repTier').value = opts.tier;
  if (opts.kind) document.getElementById('repKind').value = opts.kind;
  if (opts.tactic) document.getElementById('repTactic').value = opts.tactic;
  if (opts.q) document.getElementById('repSearch').value = opts.q;
  switchView('reports', document.querySelectorAll('.nav-tab')[1], false);
  loadReports(1, opts.tactic ? 'attck' : null);
}

async function openReportFromOverview(id) {
  const res = await fetch('/api/report_detail?id=' + encodeURIComponent(id));
  if (!res.ok) return;
  const report = await res.json();
  if (report.meta.alert_date !== report.daily_date) {
    switchView('history', document.getElementById('navHistoryBtn'));
    showHistoryReport(report);
    return;
  }
  switchView('reports', document.querySelectorAll('.nav-tab')[1], false);
  await loadReports(1);
  selectReport(id, 'md');
}

async function openChainFromOverview(chainId) {
  switchView('chains', document.querySelectorAll('.nav-tab')[2]);
  await loadChains(1, chainId);
}

function jumpToChainsByTactic(tactic) {
  document.getElementById('chainTactic').value = tactic;
  document.getElementById('chainSearch').value = '';
  document.getElementById('chainArch').value = '';
  switchView('chains', document.querySelectorAll('.nav-tab')[2], false);
  loadChains(1);
}

function resetReportFilters(reload = true) {
  ['repSearch','repTier','repKind','repTactic','repConf'].forEach(id => document.getElementById(id).value = '');
  document.getElementById('repSort').value = 'priority';
  document.getElementById('repPng').checked = false;
  document.getElementById('repChain').checked = false;
  if (reload) loadReports(1);
}

function debounceLoadReports() {
  clearTimeout(repTimer);
  repTimer = setTimeout(() => loadReports(1), 180);
}

async function loadReports(page = 1, readerMode = null) {
  const requestId = ++reportListRequest;
  const params = new URLSearchParams({
    page,
    page_size: 30,
    q: document.getElementById('repSearch').value,
    tier: document.getElementById('repTier').value,
    kind: document.getElementById('repKind').value,
    sort: document.getElementById('repSort').value,
    tactic: document.getElementById('repTactic').value,
    confidence: document.getElementById('repConf').value,
    has_png: document.getElementById('repPng').checked ? '1' : '',
    has_chain: document.getElementById('repChain').checked ? '1' : '',
  });
  const res = await fetch('/api/reports?' + params.toString());
  const data = await res.json();
  if (requestId !== reportListRequest) return;
  const box = document.getElementById('repList');

  if (!data.items.length) {
    box.innerHTML = '<div class="empty-hint">没有匹配当前筛选条件的报告</div>';
  } else {
    box.innerHTML = data.items.map(r => `
      <div class="list-item ${currentReport && currentReport.meta.id === r.id ? 'selected' : ''}" id="rep-row-${esc(r.id)}" onclick="selectReport(${jsArg(r.id)})">
        <div class="item-top">
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
            <span class="badge b-${r.priority_short}">${r.priority_short} · ${r.priority_score}</span>
            <span class="badge b-${r.kind}">${r.kind}</span>
            <span class="item-subj mono">${esc(r.subject)}</span>
          </div>
          <span style="font-size:11.5px;color:var(--text-3);">${r.has_png ? '🖼️ ' : ''}${esc(r.alert_time.slice(5, 16))}</span>
        </div>
        <div class="item-meta">
          ${r.attacker ? `<span>攻击源: <code class="mono">${esc(r.attacker)}</code></span>` : ''}
          ${r.victim_user ? `<span>归属: <b>${esc(r.victim_user)}</b></span>` : ''}
          <span>告警: <b>${r.alert_total}</b></span>
          ${r.total_out_bytes ? `<span>外发: <b>${fmtBytes(r.total_out_bytes)}</b></span>` : ''}
          <span>精度: ${esc(r.confidence)}</span>
        </div>
        <div class="item-tags">
          ${r.chain_label ? `<span class="badge b-P0">⛓️ ${esc(r.chain_label)}</span>` : ''}
          ${(r.tactics || []).slice(0, 3).map(t => `<span class="badge b-tac">${t.id} ${esc(t.cn)}</span>`).join('')}
        </div>
      </div>
    `).join('');
  }

  const totalPages = Math.max(1, Math.ceil(data.total / data.page_size));
  document.getElementById('repPager').innerHTML = `
    <span>共 <b>${data.total}</b> 份报告（第 ${data.page}/${totalPages} 页）</span>
    <div style="display:flex;gap:6px;">
      <button class="btn" ${data.page <= 1 ? 'disabled' : ''} onclick="loadReports(${data.page - 1})">上一页</button>
      <button class="btn" ${data.page >= totalPages ? 'disabled' : ''} onclick="loadReports(${data.page + 1})">下一页</button>
    </div>
  `;
  if (data.items.length && (readerMode || !data.items.some(r => r.id === currentReport?.meta.id))) {
    await selectReport(data.items[0].id, readerMode);
  } else if (!data.items.length) {
    ++reportDetailRequest;
    currentReport = null;
    document.getElementById('readerHead').textContent = '报告详情';
    document.getElementById('readerBody').innerHTML = '<div class="empty-hint">没有匹配当前筛选条件的报告</div>';
  }
}

async function selectReport(id, mode = null) {
  const requestId = ++reportDetailRequest;
  const res = await fetch('/api/report_detail?id=' + encodeURIComponent(id));
  if (!res.ok) return;
  const report = await res.json();
  if (requestId !== reportDetailRequest) return;
  currentReport = report;
  currentReaderMode = mode || (document.getElementById('repTactic').value ? 'attck' : 'md');
  document.querySelectorAll('#repList .list-item').forEach(el => el.classList.remove('selected'));
  const activeRow = document.getElementById('rep-row-' + id);
  if (activeRow) activeRow.classList.add('selected');
  renderCurrentReport();
}

function setReaderMode(mode) {
  currentReaderMode = mode;
  renderCurrentReport();
}

function renderAttckEvidence(report, selectedTactic) {
  const audit = report.attck_audit;
  const directions = {INBOUND: '入向', OUTBOUND: '出向', INTERNAL: '校内', EXTERNAL: '校外'};
  const tactics = [...report.meta.tactics].sort((a, b) => Number(b.id === selectedTactic) - Number(a.id === selectedTactic));
  const groups = tactics.map(t => {
    const g = audit.by_tactic[t.id];
    const techniques = Object.entries(g.techniques);
    const samples = g.samples.map(r => `
      <tr>
        <td><strong>${esc(r.signature)}</strong><div class="evidence-context">${esc(r.time || '时间未知')} · <span class="mono">${esc(r.source)} 第 ${r.row} 条</span></div></td>
        <td>${esc(directions[r.direction] || r.direction)}${r.direction_inferred ? '（按报告）' : ''} · ${esc([r.protocol, r.application].filter(Boolean).join(' / ') || '协议未记录')}
          <div class="evidence-context mono">${esc(r.src_ip || '—')}:${esc(r.src_port || '—')} → ${esc(r.dst_ip || '—')}:${esc(r.dst_port || '—')}</div></td>
        <td>${esc(r.action || '处置动作未记录')}</td>
        <td class="mono">${esc(r.technique || '战术级')}</td>
      </tr>`).join('');
    return `
      <article class="evidence-group" data-tactic="${esc(t.id)}">
        <header class="evidence-group-head">
          <h3><span class="attck-id mono">${esc(t.id)}</span> ${esc(t.cn)}</h3>
          <span class="evidence-context">${g.rows} 条支撑记录 · 展示 ${g.samples.length} 条样例</span>
          <div>${techniques.length ? techniques.map(([id, name]) => `<span class="badge b-tac">${esc(id)} ${esc(name)}</span>`).join(' ') : '<span class="badge b-P2">仅映射到战术</span>'}</div>
        </header>
        <div class="table-wrap"><table class="evidence-table">
          <thead><tr><th>告警签名与出处</th><th>流量上下文与端口</th><th>设备处置</th><th>技术</th></tr></thead>
          <tbody>${samples}</tbody>
        </table></div>
      </article>`;
  }).join('');
  const misses = Object.entries(audit.unmapped_reasons);
  return `<section class="evidence-section">
    <h2>ATT&amp;CK 映射依据</h2>
    <div class="evidence-context">检查了 ${audit.reviewed_rows.toLocaleString()} 条含签名的告警。设备放行仅描述处置动作，是否成功需独立证据。</div>
    ${groups || '<p class="attck-note">本报告暂未获得战术标签。</p>'}
    ${misses.length ? `<div class="evidence-misses"><h3>未纳入战术的告警</h3><ul>${misses.map(([reason, count]) => `<li>${esc(reason === '未映射' ? '签名语义或流量上下文不足' : reason)} · ${count} 条</li>`).join('')}</ul></div>` : ''}
  </section>`;
}

async function loadHistoryPage() {
  const res = await fetch('/api/history');
  if (!res.ok) return;
  const data = await res.json();
  historyLatest = data.dates[0] || '';
  const oldest = data.dates.at(-1);
  const span = oldest === historyLatest ? historyLatest : `${oldest} 至 ${historyLatest}`;
  document.getElementById('historyScope').textContent = historyLatest
    ? `${span} · ${data.reports.toLocaleString()} 份报告 · ${data.events.toLocaleString()} 条聚合告警`
    : '尚无早于昨日的归档数据。';
  document.getElementById('historyLatestButton').disabled = !historyLatest;
  ['historyFrom', 'historyTo'].forEach(id => { document.getElementById(id).max = data.latest_allowed; });
  updateHistoryModeControls();
  await loadHistory(1);
}

function updateHistoryModeControls() {
  const reports = historyMode === 'reports';
  document.getElementById('historyModeReports').classList.toggle('btn-primary', reports);
  document.getElementById('historyModeEvents').classList.toggle('btn-primary', !reports);
  document.getElementById('historyQuery').placeholder = reports ? 'IP、账号、MAC 或告警签名' : '源 IP、目标 IP 或告警签名';
  const select = document.getElementById('historyLevel');
  const previous = select.value;
  const levels = reports ? ['P0','P1','P2','P3'] : ['CRITICAL','HIGH','MEDIUM','LOW'];
  select.innerHTML = '<option value="">全部等级</option>' + levels.map(level => `<option value="${level}">${level}</option>`).join('');
  select.value = levels.includes(previous) ? previous : '';
}

function setHistoryMode(mode) {
  historyMode = mode;
  updateHistoryModeControls();
  loadHistory(1);
}

function filterLastArchiveDay() {
  if (!historyLatest) return;
  document.getElementById('historyFrom').value = historyLatest;
  document.getElementById('historyTo').value = historyLatest;
  loadHistory(1);
}

function resetHistoryFilters() {
  ['historyFrom','historyTo','historyQuery','historyLevel'].forEach(id => { document.getElementById(id).value = ''; });
  loadHistory(1);
}

async function loadHistory(page = 1) {
  const requestId = ++historyRequest;
  const reports = historyMode === 'reports';
  const from = document.getElementById('historyFrom').value;
  const to = document.getElementById('historyTo').value;
  const box = document.getElementById('historyResults');
  const pager = document.getElementById('historyPager');
  if (from && to && from > to) {
    box.textContent = '开始日期须早于或等于结束日期。';
    pager.innerHTML = '';
    return;
  }
  const params = new URLSearchParams({
    page, from, to, scope: 'history', q: document.getElementById('historyQuery').value,
    [reports ? 'tier' : 'severity']: document.getElementById('historyLevel').value,
  });
  const res = await fetch((reports ? '/api/reports?' : '/api/history/events?') + params);
  if (requestId !== historyRequest) return;
  if (!res.ok) {
    box.textContent = '检索失败，请检查日期范围后重试。';
    pager.innerHTML = '';
    return;
  }
  const data = await res.json();
  if (requestId !== historyRequest) return;
  if (!data.items.length) {
    box.innerHTML = '<div class="empty-hint">没有匹配当前条件的历史记录</div>';
  } else {
    const header = reports ? ['归档日期', '报告主体', '报告类别', '风险', '告警线索', '报告']
      : ['归档日期 / 最近观测', '源 → 目标', '告警签名', '等级 / 动作', '命中次数', '报告'];
    const rows = reports ? data.items.map(r => `<tr>
      <td class="mono">${esc(r.alert_date)}</td><td><strong class="mono">${esc(r.subject)}</strong></td>
      <td>${esc(KIND_LABELS[r.kind] || r.kind)}</td><td><span class="badge b-${esc(r.priority_short)}">${esc(r.priority_short)}</span></td>
      <td>${esc((r.top_attacks || []).slice(0, 2).join(' · ') || '—')}</td>
      <td><button class="btn" onclick="openHistoryReport(${jsArg(r.id)})">查看报告</button></td></tr>`)
      : data.items.map(r => `<tr>
      <td class="mono">${esc(r.alert_date)}<div class="evidence-context">${esc(r.last_seen || '')}</div></td>
      <td class="mono">${esc(r.src_ip || '—')}:${esc(r.src_port || '—')} → ${esc(r.dst_ip || '—')}:${esc(r.dst_port || '—')}<div class="evidence-context">${esc(r.protocol || '')}</div></td>
      <td>${esc(r.attack_name || '—')}</td><td>${esc(r.severity || '—')}<div class="evidence-context">${esc(r.action || '')}</div></td>
      <td>${Number(r.event_count || 0).toLocaleString()}
        ${r.tracked ? '<div class="evidence-context">已按明细结算 ' + Number(r.covered_count || 0) + ' · 未结算 ' + Math.max(0, Number(r.event_count || 0) - Number(r.covered_count || 0)) + '</div>' : ''}
        ${r.tracked ? '<details ontoggle="showEventAlerts(this, ' + jsArg(r.fingerprint) + ')"><summary>原始告警</summary><div></div></details>' : ''}
      </td>
      <td>${r.report_id ? `<button class="btn" onclick="openHistoryReport(${jsArg(r.report_id)})">查看报告</button>` : '—'}</td></tr>`);
    box.innerHTML = `<table class="history-table"><thead><tr>${header.map(v => `<th>${v}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table>`;
  }
  const pages = Math.max(1, Math.ceil(data.total / data.page_size));
  pager.innerHTML = `<span>${data.total.toLocaleString()} ${reports ? '份报告' : '条聚合告警'} · 第 ${page} / ${pages} 页</span>
    <div class="history-tools"><button class="btn" ${page <= 1 ? 'disabled' : ''} onclick="loadHistory(${page - 1})">上一页</button>
    <button class="btn" ${page >= pages ? 'disabled' : ''} onclick="loadHistory(${page + 1})">下一页</button></div>`;
}

async function showEventAlerts(details, fingerprint, offset = 0) {
  if (!details.open || (!offset && details.dataset.loaded)) return;
  const list = details.querySelector('div');
  if (!offset) list.textContent = '读取明细…';
  try {
    const res = await fetch('/api/history/events/' + encodeURIComponent(fingerprint) + '/alerts?offset=' + offset);
    if (!res.ok) throw new Error();
    const data = await res.json();
    if (!offset) list.replaceChildren();
    for (const row of data.items) {
      const line = document.createElement('div');
      line.className = 'evidence-context mono';
      line.textContent = row.time + ' ' + row.src + ':' + row.sport + ' → ' + row.dst + ':' + row.dport
        + ' ' + row.protocol + ' · ' + row.covered + '/' + row.hits + ' 已结算';
      list.append(line);
    }
    details.dataset.loaded = '1';
    if (data.next_offset !== null) {
      const more = document.createElement('button');
      more.className = 'btn';
      more.textContent = '更多明细';
      more.onclick = () => {
        more.remove();
        showEventAlerts(details, fingerprint, data.next_offset);
      };
      list.append(more);
    }
  } catch (_) {
    list.textContent = '明细读取失败，重新展开可重试。';
    delete details.dataset.loaded;
  }
}

async function openHistoryReport(id) {
  const requestId = ++historyDetailRequest;
  const res = await fetch('/api/report_detail?id=' + encodeURIComponent(id));
  if (!res.ok) return;
  const report = await res.json();
  if (requestId === historyDetailRequest) showHistoryReport(report);
}

function showHistoryReport(report) {
  historyReport = report;
  renderHistoryReport('md');
  const dialog = document.getElementById('historyReportDialog');
  if (!dialog.open) dialog.showModal();
}

function renderHistoryReport(mode) {
  const meta = historyReport.meta;
  document.getElementById('historyReportTitle').textContent = `${meta.alert_date || '日期待核实'} · ${meta.subject}`;
  document.getElementById('historyReaderMd').classList.toggle('btn-primary', mode === 'md');
  document.getElementById('historyReaderAttck').classList.toggle('btn-primary', mode === 'attck');
  document.getElementById('historyReportContent').innerHTML = mode === 'attck'
    ? renderAttckEvidence(historyReport, '') : renderMarkdown(historyReport.markdown, meta.id);
  document.getElementById('historyReportDialog').scrollTop = 0;
}

function renderCurrentReport() {
  if (!currentReport) return;
  const m = currentReport.meta;
  document.getElementById('readerHead').innerHTML = `
    <div>
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
        <span class="badge b-${m.priority_short}">${esc(m.priority_tier)} (${m.priority_score}分)</span>
        <span class="badge b-${m.kind}">${esc(KIND_LABELS[m.kind] || m.kind)}</span>
        <strong class="mono" style="font-size:15px;">${esc(m.subject)}</strong>
        ${m.chain_id ? `<button class="btn" style="padding:2px 8px;font-size:11.5px;" onclick="openChainFromOverview(${jsArg(m.chain_id)})">查看关联攻击链</button>` : ''}
      </div>
      <div style="font-size:12px;color:var(--text-3);margin-top:4px;">
        高危判据：${esc((m.priority_reasons || []).join(' · '))} ｜ 文件：<span class="mono">${esc(m.id)}</span>
      </div>
    </div>
    <div style="display:flex;gap:6px;flex-wrap:wrap;">
      <button class="btn ${currentReaderMode==='md'?'btn-primary':''}" onclick="setReaderMode('md')">📄 溯源报告正文</button>
      <button class="btn ${currentReaderMode==='attck'?'btn-primary':''}" onclick="setReaderMode('attck')">ATT&amp;CK 证据</button>
      ${currentReport.final_markdown ? `<button class="btn ${currentReaderMode==='final'?'btn-primary':''}" onclick="setReaderMode('final')">🤖 LLM 研判结论</button>` : ''}
      <button class="btn ${currentReaderMode==='json'?'btn-primary':''}" onclick="setReaderMode('json')">🧩 结构化证据 JSON</button>
      <button class="btn" style="border-color:var(--primary);color:var(--primary);" onclick="escalateReportToAgent(${jsArg(m.subject)})">🤖 派发 Super-Agent 深挖</button>
    </div>
  `;

  const body = document.getElementById('readerBody');
  if (currentReaderMode === 'attck') {
    body.innerHTML = renderAttckEvidence(currentReport, document.getElementById('repTactic').value);
  } else if (currentReaderMode === 'json') {
    body.innerHTML = `<pre style="background:#0f172a;color:#e2e8f0;padding:16px;border-radius:10px;overflow:auto;font-size:12.5px;"><code>${esc(JSON.stringify(currentReport.evidence, null, 2))}</code></pre>`;
  } else if (currentReaderMode === 'final') {
    body.innerHTML = renderMarkdown(currentReport.final_markdown, m.id);
  } else {
    body.innerHTML = renderMarkdown(currentReport.markdown, m.id);
  }
  body.scrollTop = 0;
}

function debounceLoadChains() {
  clearTimeout(chainTimer);
  chainTimer = setTimeout(() => loadChains(1), 180);
}

async function loadChains(page = 1, autoSelectId = null) {
  const requestId = ++chainListRequest;
  const params = new URLSearchParams({
    page,
    page_size: 25,
    q: document.getElementById('chainSearch').value,
    archetype: document.getElementById('chainArch').value,
    tactic: document.getElementById('chainTactic').value,
  });
  const res = await fetch('/api/chains?' + params.toString());
  const data = await res.json();
  if (requestId !== chainListRequest) return;
  currentChainList = data.items || [];
  const box = document.getElementById('chainList');

  if (!currentChainList.length) {
    box.innerHTML = '<div class="empty-hint">未找到符合筛选条件的跨阶段攻击链</div>';
    document.getElementById('chainHead').textContent = '攻击链详情';
    document.getElementById('chainBody').innerHTML = '<div class="empty-hint">当前没有可显示的攻击链</div>';
  } else {
    box.innerHTML = currentChainList.map((c, idx) => `
      <div class="list-item" id="chain-row-${idx}" onclick="selectChain(${idx})">
        <div class="item-top">
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
            <span class="badge b-${c.chain_score >= 600 ? 'P0' : 'P1'}">${c.chain_score}分 · ${c.top_severity}</span>
            <span class="item-subj mono">${esc(c.entity_type)}:${esc(c.entity)}</span>
          </div>
          <span style="font-size:11.5px;color:var(--text-3);">${c.stage_count} 阶段 / ${c.event_count} 事件</span>
        </div>
        <div style="font-size:12.5px;font-weight:600;color:var(--text);margin-top:3px;">${esc(c.archetype_label)}</div>
        <div class="item-tags">
          ${(c.tactics || []).slice(0, 4).map(t => `<span class="badge b-tac">${t.tactic_id} ${esc(t.tactic_cn)}</span>`).join('')}
        </div>
      </div>
    `).join('');
    let pickIdx = 0;
    if (autoSelectId) {
      const found = currentChainList.findIndex(x => x.chain_id === autoSelectId);
      if (found >= 0) pickIdx = found;
    }
    selectChain(pickIdx);
  }

  const totalPages = Math.max(1, Math.ceil(data.total / data.page_size));
  document.getElementById('chainPager').innerHTML = `
    <span>共 <b>${data.total}</b> 条攻击链（第 ${data.page}/${totalPages} 页）</span>
    <div style="display:flex;gap:6px;">
      <button class="btn" ${data.page <= 1 ? 'disabled' : ''} onclick="loadChains(${data.page - 1})">上一页</button>
      <button class="btn" ${data.page >= totalPages ? 'disabled' : ''} onclick="loadChains(${data.page + 1})">下一页</button>
    </div>
  `;
}

function selectChain(idx) {
  const c = currentChainList[idx];
  if (!c) return;
  document.querySelectorAll('#chainList .list-item').forEach(el => el.classList.remove('selected'));
  const row = document.getElementById('chain-row-' + idx);
  if (row) row.classList.add('selected');

  document.getElementById('chainHead').innerHTML = `
    <div>
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
        <span class="badge b-P0">${c.chain_score} 分 · ${esc(c.top_severity)}</span>
        <strong class="mono" style="font-size:16px;">${esc(c.entity_type)}:${esc(c.entity)}</strong>
        <span class="badge b-outbound">${esc(c.archetype_label)}</span>
      </div>
      <div style="font-size:12px;color:var(--text-3);margin-top:4px;">
        活跃时间跨度：${esc(c.first_seen)} ~ ${esc(c.last_seen)} ｜ 聚合事件 ${c.event_count} 条（原始告警 ${c.raw_hit_count} 次）｜ 方向：${esc((c.directions || []).join(' + '))}
      </div>
    </div>
    <div style="display:flex;gap:6px;flex-wrap:wrap;">
      ${(c.linked_report_ids || []).map(rid => `<button class="btn btn-primary" onclick="openReportFromOverview(${jsArg(rid)})">📑 打开报告: ${esc(rid.split('/').pop().slice(0, 26))}…</button>`).join('')}
      <button class="btn" onclick="jumpToReports({q:${jsArg(c.target_entity || c.entity)}})">🔍 检索该实体全部报告</button>
    </div>
  `;

  const STAGES = [
    { order: 1, name: '1. 侦察探测', sub: 'TA0043 / TA0007' },
    { order: 2, name: '2. 凭据爆破', sub: 'TA0006 Creds' },
    { order: 3, name: '3. 漏洞利用/执行', sub: 'TA0001 / TA0002' },
    { order: 4, name: '4. 后门持久化', sub: 'TA0003 Persist' },
    { order: 5, name: '5. 远控/隐蔽隧道', sub: 'TA0011 C2/Tunnel' },
    { order: 6, name: '6. 校内横向移动', sub: 'TA0008 Lateral' },
    { order: 7, name: '7. 挖矿/窃密/外攻', sub: 'TA0010 / TA0040' },
  ];
  const hitOrders = new Set((c.tactics || []).map(t => t.stage_order));

  const stepperHtml = `<div class="stepper">${STAGES.map(s => `
    <div class="step-node ${hitOrders.has(s.order) ? 'lit' : ''}">
      <div class="step-num">${s.sub}</div>
      <div class="step-title">${s.name}</div>
    </div>
  `).join('')}</div>`;

  const tlHtml = (c.timeline || []).map(e => {
    const blocked = /drop|reset|block|deny/i.test(e.action || '');
    return `
      <div class="tl-item">
        <div class="mono" style="color:var(--text-3);font-size:12px;">${esc(e.time)}</div>
        <div><span class="badge b-${e.direction === 'INBOUND' ? 'inbound' : 'outbound'}">${esc(e.direction)}</span></div>
        <div>
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
            <span class="badge b-tac">${esc(e.tactic_id)} · ${esc(e.tactic_cn)}</span>
            <strong class="mono">${esc(e.attack_name)}</strong>
            <span class="badge ${blocked ? 'b-P3' : 'b-P1'}">${blocked ? '已拦截 ' : '未阻断 '}${esc(e.action)}</span>
            <span style="color:var(--text-3);">×${e.event_count}次</span>
          </div>
          <div class="mono" style="font-size:12px;color:var(--text-3);margin-top:3px;">
            ${esc(e.src_ip)}:${esc(e.src_port || '*')} → ${esc(e.dst_ip)}:${esc(e.dst_port || '*')}
          </div>
        </div>
      </div>
    `;
  }).join('');

  document.getElementById('chainBody').innerHTML = `
    <h3 style="margin-top:0;">攻击链节点与战术覆盖</h3>
    ${stepperHtml}
    <h3>按时间排序的跨阶段攻防事件流（最多展示前 25 个聚合节点）</h3>
    <div style="border:1px solid var(--border);border-radius:10px;overflow:hidden;">${tlHtml}</div>
  `;
}

async function reloadData() {
  document.getElementById('loadedAtText').textContent = '正在重新扫描索引…';
  await fetch('/api/reload', { method: 'POST' });
  await loadOverview();
  if (document.getElementById('view-reports').classList.contains('active')) loadReports(1);
  if (document.getElementById('view-chains').classList.contains('active')) loadChains(1);
  if (document.getElementById('view-history').classList.contains('active')) loadHistoryPage();
  if (document.getElementById('view-ipclass').classList.contains('active')) loadIpClass(ipClassPage, false);
  if (document.getElementById('view-superagent').classList.contains('active')) loadSuperAgent();
}

/* ---------------- PUBLIC IP CLASSIFICATION CONTROLLER ---------------- */
const IP_STATUS_META = {
  confirmed: { badge: 'b-ok', color: 'var(--ok)', sub: '隧道数据正向验证' },
  partial: { badge: 'b-P2', color: 'var(--primary)', sub: '命中部分观测记录' },
  conflict: { badge: 'b-P0', color: 'var(--p0)', sub: '观测与原标签冲突' },
  insufficient: { badge: 'b-P3', color: 'var(--text-2)', sub: '抽查窗口未见记录' },
  pending: { badge: 'b-P3', color: 'var(--text-3)', sub: '等待隧道实证核验' },
};

function ipClassBuildUrl() {
  const filters = new URLSearchParams();
  if (ipClassSearch) filters.set('q', ipClassSearch);
  if (ipClassCategory) filters.set('category', ipClassCategory);
  if (ipClassStatus) filters.set('status', ipClassStatus);
  const qs = filters.toString();
  return '/ip-classification' + (qs ? '?' + qs : '');
}

function syncIpClassFromUrl() {
  const params = new URLSearchParams(location.search);
  ipClassSearch = (params.get('q') || '').trim();
  ipClassCategory = params.get('category') || '';
  ipClassStatus = params.get('status') || '';
  const inp = document.getElementById('ipQueryInput');
  if (inp) inp.value = ipClassSearch;
}

async function loadIpClassPage() {
  const key = `${ipClassSearch}|${ipClassCategory}|${ipClassStatus}`;
  if (!ipClassLoaded || key !== ipClassLastKey) {
    await loadIpClass(1, false);
  }
}

function toggleIpStatusFilter(st) {
  ipClassStatus = (ipClassStatus === st) ? '' : st;
  const sel = document.getElementById('ipStatusFilter');
  if (sel) sel.value = ipClassStatus;
  loadIpClass(1, true);
}

function toggleIpCategoryFilter(catId) {
  const s = String(catId);
  ipClassCategory = (ipClassCategory === s) ? '' : s;
  const sel = document.getElementById('ipCategoryFilter');
  if (sel) sel.value = ipClassCategory;
  loadIpClass(1, true);
}

function submitIpClassFilters() {
  ipClassSearch = document.getElementById('ipQueryInput').value.trim();
  ipClassCategory = document.getElementById('ipCategoryFilter').value;
  ipClassStatus = document.getElementById('ipStatusFilter').value;
  loadIpClass(1, true);
}

function resetIpClassFilters() {
  ipClassSearch = '';
  ipClassCategory = '';
  ipClassStatus = '';
  document.getElementById('ipQueryInput').value = '';
  document.getElementById('ipCategoryFilter').value = '';
  document.getElementById('ipStatusFilter').value = '';
  loadIpClass(1, true);
}

function renderIpClassOverview(data) {
  const fmt = n => Number(n || 0).toLocaleString('zh-CN');
  const auditNote = data.generated_at
    ? `隧道核验于 ${data.generated_at.slice(0, 16).replace('T', ' ')} 完成（北京时间）`
    : '当前分类版本等待核验';
  document.getElementById('ipClassScope').textContent = `${fmt(data.source_count)} 个在册公网地址 · ${auditNote}`;

  // Populate select options & Status KPI row
  const catSel = document.getElementById('ipCategoryFilter');
  const stSel = document.getElementById('ipStatusFilter');
  catSel.innerHTML = '<option value="">全部类别</option>' +
    (data.categories || []).map(c => `<option value="${esc(c.id)}">类别 ${esc(c.id)} · ${esc(c.name)}</option>`).join('');
  catSel.value = ipClassCategory;

  const statusOrder = ['confirmed', 'partial', 'conflict', 'insufficient', 'pending'];
  const statusEntries = statusOrder
    .filter(k => data.statuses && k in data.statuses)
    .map(k => ({
      id: k,
      name: data.statuses[k],
      count: (data.categories || []).reduce((acc, c) => acc + Number((c.counts || {})[k] || 0), 0),
    }))
    .filter(x => !(x.id === 'pending' && x.count === 0));

  stSel.innerHTML = '<option value="">全部状态</option>' +
    statusEntries.map(s => `<option value="${esc(s.id)}">${esc(s.name)}</option>`).join('');
  stSel.value = ipClassStatus;

  const allCard = `
    <button type="button" class="ip-kpi-btn" aria-pressed="${ipClassStatus === ''}" onclick="toggleIpStatusFilter('')">
      <div class="kpi-label">在册地址总数</div>
      <div class="kpi-val">${fmt(data.source_count)}</div>
      <div class="kpi-sub">八类公网 IP 全集</div>
    </button>`;
  const stCards = statusEntries.map(s => {
    const meta = IP_STATUS_META[s.id] || IP_STATUS_META.pending;
    const pct = data.source_count ? ((s.count / data.source_count) * 100).toFixed(1) : '0.0';
    return `
      <button type="button" class="ip-kpi-btn" aria-pressed="${ipClassStatus === s.id}" onclick="toggleIpStatusFilter(${jsArg(s.id)})">
        <div class="kpi-label">${esc(s.name)}</div>
        <div class="kpi-val" style="color:${meta.color};">${fmt(s.count)}</div>
        <div class="kpi-sub">占比 ${pct}% · ${esc(meta.sub)}</div>
      </button>`;
  }).join('');
  document.getElementById('ipStatusKpis').innerHTML = allCard + stCards;

  // Eight-category cards (matching MITRE ATT&CK matrix cells)
  const catNames = {};
  document.getElementById('ipCategoryGrid').innerHTML = (data.categories || []).map(entry => {
    const idStr = String(entry.id);
    catNames[idStr] = entry.name;
    const sharePct = data.source_count ? ((entry.total / data.source_count) * 100).toFixed(1) : '0.0';
    const confirmPct = entry.total ? Math.min(100, Math.round(((entry.counts.confirmed || 0) / entry.total) * 100)) : 0;
    const caption = data.generated_at
      ? `实证吻合 ${fmt(entry.counts.confirmed)} · 冲突 ${fmt(entry.counts.conflict)}`
      : '待核验';
    return `
      <button type="button" class="attck-cell" aria-pressed="${ipClassCategory === idStr}" onclick="toggleIpCategoryFilter(${jsArg(idStr)})">
        <div class="attck-card-head">
          <span class="attck-id mono">类别 ${esc(idStr)}</span>
          <span class="badge b-tac">${sharePct}%</span>
        </div>
        <div class="attck-name">${esc(entry.name)}</div>
        <div>
          <div class="attck-nums">
            <strong>${fmt(entry.total)}</strong>
            <span>吻合率 ${confirmPct}%</span>
          </div>
          <div class="attck-track"><div style="width:${confirmPct}%"></div></div>
          <div class="evidence-context attck-card-note">${esc(caption)}</div>
        </div>
      </button>`;
  }).join('');

  // Active filter summary pills in matrix header
  const activeTags = [];
  if (ipClassCategory && catNames[ipClassCategory]) activeTags.push(`<span class="badge b-P2">类别 ${esc(ipClassCategory)}: ${esc(catNames[ipClassCategory])}</span>`);
  if (ipClassStatus && data.statuses[ipClassStatus]) activeTags.push(`<span class="badge b-P2">状态: ${esc(data.statuses[ipClassStatus])}</span>`);
  if (ipClassSearch) activeTags.push(`<span class="badge b-tac">检索: ${esc(ipClassSearch)}</span>`);
  document.getElementById('ipActiveFilterSummary').innerHTML = activeTags.length
    ? activeTags.join('') + `<button type="button" class="btn" style="padding:3px 9px;font-size:12px;" onclick="resetIpClassFilters()">重置</button>`
    : '<span>当前展示全量分类</span>';

  // Coverage details
  const covItems = Object.entries(data.coverage || {}).map(([key, src]) => {
    const label = (data.sources || {})[key] || key;
    const period = src.last ? `，${src.first} 至 ${src.last}` : '';
    const scope = src.batches
      ? `成功 ${src.completed} / ${src.batches} 批` + (src.since ? `，自 ${src.since}` : period)
      : `${src.windows} 个五分钟窗口${period}`;
    const err = src.errors ? `，失败 ${src.errors} 次` : '';
    return `<li><strong>${esc(label)}</strong> · ${esc(scope + err)}</li>`;
  });
  document.getElementById('ipCoverageList').innerHTML = covItems.join('') || '<li>暂无覆盖明细</li>';
}

function renderIpClassRows(data) {
  const fmt = n => Number(n || 0).toLocaleString('zh-CN');
  const names = Object.fromEntries((data.categories || []).map(c => [c.id, c.name]));
  const items = data.items || [];
  const box = document.getElementById('ipClassResults');
  const pager = document.getElementById('ipClassPager');

  if (!items.length) {
    box.innerHTML = '<div class="empty-hint">没有符合当前筛选条件的公网 IP 地址</div>';
  } else {
    const rowsHtml = items.map(row => {
      const stMeta = IP_STATUS_META[row.status] || IP_STATUS_META.pending;
      const stLabel = (data.statuses || {})[row.status] || row.status;
      const entries = Object.entries(row.evidence || {}).filter(([k]) => (data.sources || {})[k]);
      let evHtml = '';
      if (entries.length) {
        const lis = entries.map(([key, ev]) => {
          let text = `${data.sources[key]} · ${fmt(ev[0])}${key.startsWith('chain') ? ' 组连接' : ' 条记录'}`;
          if (key === 'bind') text += ` · 有效 ${fmt(ev[3])} 条`;
          if (key === 'history' || key === 'lan') text += ` · ${fmt(ev[1])} 个不同终端标识`;
          if (key.startsWith('edge') || key === 'iwan') text += ` · 单窗口最多 ${fmt(ev[1])} 个源地址`;
          if (ev[2]) text += ` · ${String(ev[2]).slice(0, 16)}`;
          return `<li>${esc(text)}</li>`;
        }).join('');
        evHtml = `<details class="ip-ev-details"><summary>查看证据（${entries.length} 项）</summary><ul>${lis}</ul></details>`;
      }
      return `<tr>
        <td class="mono"><strong>${esc(row.ip)}</strong></td>
        <td><span class="badge b-tac">类别 ${esc(row.category)}</span> ${esc(names[row.category] || row.category)}</td>
        <td><span class="badge ${stMeta.badge}">${esc(stLabel)}</span></td>
        <td class="mono">${esc(row.latest ? String(row.latest).slice(0, 16) : '—')}</td>
        <td><div>${esc(row.detail || '—')}</div>${evHtml}</td>
      </tr>`;
    }).join('');

    box.innerHTML = `
      <table class="history-table">
        <thead>
          <tr>
            <th>公网 IP</th>
            <th>当前类别</th>
            <th>核验状态</th>
            <th>最新证据</th>
            <th>核验依据</th>
          </tr>
        </thead>
        <tbody>${rowsHtml}</tbody>
      </table>`;
  }

  ipClassPage = data.page || 1;
  const limit = data.limit || 30;
  const pages = Math.max(1, Math.ceil((data.total || 0) / limit));
  pager.innerHTML = `
    <span>共 <b>${fmt(data.total || 0)}</b> 条地址 · 第 ${ipClassPage} / ${pages} 页</span>
    <div class="history-tools">
      <button class="btn" ${ipClassPage <= 1 ? 'disabled' : ''} onclick="loadIpClass(${ipClassPage - 1}, false)">上一页</button>
      <button class="btn" ${ipClassPage >= pages ? 'disabled' : ''} onclick="loadIpClass(${ipClassPage + 1}, false)">下一页</button>
    </div>`;
}

async function loadIpClass(targetPage = 1, updateUrl = true) {
  const reqId = ++ipClassRequest;
  const box = document.getElementById('ipClassResults');
  const pager = document.getElementById('ipClassPager');
  if (!ipClassLoaded) {
    box.innerHTML = '<div class="empty-hint">正在读取公网 IP 分类表与隧道核验结果…</div>';
  }
  if (updateUrl && document.getElementById('view-ipclass').classList.contains('active')) {
    history.replaceState(null, '', ipClassBuildUrl());
  }
  const params = new URLSearchParams({ page: targetPage });
  if (ipClassSearch) params.set('q', ipClassSearch);
  if (ipClassCategory) params.set('category', ipClassCategory);
  if (ipClassStatus) params.set('status', ipClassStatus);

  try {
    const res = await fetch('/api/ip-classification?' + params.toString());
    const data = await res.json();
    if (reqId !== ipClassRequest) return;
    if (!res.ok) throw new Error(data.error || '读取分类表失败。');
    ipClassLoaded = true;
    ipClassLastKey = `${ipClassSearch}|${ipClassCategory}|${ipClassStatus}`;
    renderIpClassOverview(data);
    renderIpClassRows(data);
  } catch (err) {
    if (reqId !== ipClassRequest) return;
    box.innerHTML = `<div class="callout callout-WARNING">${esc(err.message || '读取分类表失败。')}</div>`;
    pager.innerHTML = '';
  }
}

/* ---------------- SUPER-AGENT HUB CONTROLLER ---------------- */
let saState = null;
let currentTicketId = '';
let saRightTab = 'ticket';

async function refreshSaBadgeOnly() {
  try {
    const res = await fetch('/api/sa/state');
    const data = await res.json();
    saState = data;
    updateSaBadge(data.summary);
  } catch (_) {}
}

function updateSaBadge(sum) {
  const b = document.getElementById('saPendingBadge');
  if (!b || !sum) return;
  const n = Number(sum.pending_checkpoints || 0);
  if (n > 0) { b.style.display = 'inline-block'; b.textContent = n; }
  else { b.style.display = 'none'; }
}

function toggleLlmConfigBox() {
  const box = document.getElementById('llmConfigBox');
  box.style.display = box.style.display === 'none' ? 'block' : 'none';
  if (saState && saState.llm) {
    document.getElementById('cfgBaseUrl').value = saState.llm.base_url || '';
    document.getElementById('cfgModel').value = saState.llm.model || '';
  }
}

async function saveLlmConfig() {
  const payload = {
    base_url: document.getElementById('cfgBaseUrl').value,
    model: document.getElementById('cfgModel').value,
    api_key: document.getElementById('cfgApiKey').value,
  };
  const res = await fetch('/api/sa/llm_config', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const data = await res.json();
  document.getElementById('cfgApiKey').value = '';
  document.getElementById('llmConfigBox').style.display = 'none';
  await loadSuperAgent();
  alert('推理引擎配置已更新：' + (data.llm ? data.llm.engine_mode : 'OK'));
}

function setSaRightTab(tab) {
  saRightTab = tab;
  document.getElementById('tabBtnTicket').className = 'btn ' + (tab === 'ticket' ? 'btn-primary' : '');
  document.getElementById('tabBtnEnv').className = 'btn ' + (tab === 'env' ? 'btn-primary' : '');
  if (tab === 'env') {
    document.getElementById('saTicketReplyBar').style.display = 'none';
    renderEnvAndWatchdog();
  } else {
    if (currentTicketId) selectSaTicket(currentTicketId);
    else if (saState && saState.tickets && saState.tickets.length) selectSaTicket(saState.tickets[0].ticket_id);
  }
}

async function loadSuperAgent(keepSelected = true) {
  const statusFilter = document.getElementById('saTicketFilter') ? document.getElementById('saTicketFilter').value : '';
  const res = await fetch('/api/sa/state?status=' + encodeURIComponent(statusFilter));
  const data = await res.json();
  saState = data;
  updateSaBadge(data.summary);

  const eng = document.getElementById('saEngineBadge');
  if (eng && data.llm) {
    eng.textContent = data.llm.engine_mode + ' · ' + data.llm.model;
    eng.className = 'badge ' + (data.llm.has_api_key ? 'b-P0' : 'b-P2');
  }

  const s = data.summary || {};
  document.getElementById('saFunnelSummary').innerHTML = `
    注意力压缩比：原始事件 <strong>23,901</strong> → 存证报告 <strong>1,057</strong> → 实体订阅工单 <strong>${s.tickets_total || 0}</strong> ｜
    ⏳ 待人工契约拍板：<strong style="color:var(--p0);">${s.pending_checkpoints || 0}</strong> ｜
    ✅ 环外 Watchdog 核验通过：<strong style="color:var(--ok);">${s.verified || 0}</strong> ｜
    🛑 幻觉拦截隔离：<strong>${s.quarantined || 0}</strong> ｜
    🔧 原子工具回执：<strong>${s.tool_receipts || 0}</strong> 份
  `;

  // Multi-turn Router Chat stream
  const chatArr = (data.router_chat || []).slice(-8);
  const chatBox = document.getElementById('routerLatestReply');
  if (chatArr.length) {
    chatBox.innerHTML = chatArr.map(c => `
      <div class="sa-msg ${c.role === 'human' ? 'human' : 'router'}" style="margin:0 0 6px 0; padding:7px 10px;">
        <div style="font-size:11px;color:var(--text-3);margin-bottom:2px;">
          <strong>${c.role === 'human' ? '🧑‍💻 您' : '🤖 Router 智能体'}</strong> · ${esc(c.created_at || '')}
        </div>
        <div>${c.role === 'human' ? esc(c.content) : renderMarkdown(c.content)}</div>
      </div>
    `).join('');
    chatBox.scrollTop = chatBox.scrollHeight;
  }

  // Render Ticket List
  const box = document.getElementById('saTicketList');
  const tickets = data.tickets || [];
  if (!tickets.length) {
    box.innerHTML = '<div class="empty-hint">暂无符合该状态的订阅工单</div>';
  } else {
    box.innerHTML = tickets.map(t => {
      const wdIcon = t.epistemic_status === 'verified' ? '✅已核验' : (t.epistemic_status === 'quarantined' ? '🛑隔离' : '⏳待验');
      const stLabel = t.status === 'awaiting_human' ? '⏳待拍板' : (t.status === 'resolved' ? '✅已闭环' : t.status);
      return `
        <div class="list-item ${currentTicketId === t.ticket_id ? 'selected' : ''}" id="sa-tkt-${esc(t.ticket_id)}" onclick="selectSaTicket(${jsArg(t.ticket_id)})">
          <div class="item-top">
            <div style="display:flex;align-items:center;gap:5px;flex-wrap:wrap;">
              <span class="badge b-${t.tier}">${esc(t.tier)} · ${t.priority_score}分</span>
              <span class="badge b-${t.status==='awaiting_human'?'P1':'P3'}">${stLabel}</span>
              <span class="badge b-tac">${wdIcon}</span>
            </div>
            <span class="mono" style="font-size:11px;color:var(--text-3);">${esc(t.ticket_id)}</span>
          </div>
          <div class="item-title" style="margin-top:4px;">${esc(t.title)}</div>
          <div class="item-meta mono" style="font-size:11.5px;">
            ${esc(t.entity_key)} ${t.subject_account ? '· 账号:' + esc(t.subject_account) : ''} · 聚合×${t.event_count}
          </div>
        </div>
      `;
    }).join('');
  }

  if (saRightTab === 'env') {
    renderEnvAndWatchdog();
  } else if (tickets.length) {
    const pick = (keepSelected && currentTicketId && tickets.some(x => x.ticket_id === currentTicketId))
      ? currentTicketId : tickets[0].ticket_id;
    await selectSaTicket(pick);
  }
}

async function selectSaTicket(tid) {
  currentTicketId = tid;
  saRightTab = 'ticket';
  document.getElementById('tabBtnTicket').className = 'btn btn-primary';
  document.getElementById('tabBtnEnv').className = 'btn';
  document.querySelectorAll('#saTicketList .list-item').forEach(el => el.classList.remove('selected', 'active'));
  const rowEl = document.getElementById('sa-tkt-' + tid);
  if (rowEl) rowEl.classList.add('selected');

  const res = await fetch('/api/sa/ticket?id=' + encodeURIComponent(tid));
  const data = await res.json();
  const t = data.ticket;
  const msgs = data.messages || [];
  const receipts = data.receipts || [];
  const chks = (data.checkpoints || []).filter(c => c.status === 'pending');

  document.getElementById('saInspectorTitle').innerHTML = `
    <span class="mono">${esc(t.ticket_id)}</span> · ${esc(t.entity_key)}
    ${t.linked_report ? `<button class="btn" style="padding:2px 8px;font-size:11.5px;margin-left:8px;" onclick="openReportFromOverview(${jsArg(t.linked_report)})">📑 查看底层基础报告</button>` : ''}
  `;
  document.getElementById('saTicketReplyBar').style.display = 'flex';

  const chkHtml = chks.map(c => `
    <div class="sa-chk-card">
      <div style="font-weight:700; font-size:13.5px; margin-bottom:6px;">🚦 待人工契约拍板：${esc(c.title)}</div>
      <div style="font-size:12px; color:var(--text-2); margin-bottom:8px;">Super-Agent 推荐动作：<strong>${esc(c.recommendation)}</strong></div>
      <div style="display:flex; gap:8px; flex-wrap:wrap;">
        ${(c.options || []).map(opt => `
          <button class="btn ${opt === c.recommendation ? 'btn-primary' : ''}" onclick="decideCheckpoint(${jsArg(c.checkpoint_id)}, ${jsArg(opt)})">
            ✍️ ${esc(opt)}
          </button>
        `).join('')}
      </div>
    </div>
  `).join('');

  const msgHtml = msgs.map(m => {
    const extraCls = (m.role === 'watchdog' && m.content.includes('QUARANTINED')) ? 'quarantined' : '';
    const roleMap = {
      human: '🧑‍💻 安全管理员指令',
      router: '📡 Router 调度器',
      worker_thought: '🧠 Worker 推理思考',
      tool_call: '🔧 原子工具调用',
      tool_result: '📥 底层数据回执',
      worker_final: '📋 Worker 研判结论',
      watchdog: '🛡️ 环外 Watchdog 监督器',
    };
    const bodyHtml = (m.role === 'worker_final' || m.role === 'watchdog' || m.role === 'router')
      ? renderMarkdown(m.content) : esc(m.content);
    return `
      <div class="sa-msg ${esc(m.role)} ${extraCls}">
        <div style="display:flex;justify-content:space-between;font-size:11px;color:var(--text-3);margin-bottom:4px;">
          <strong>${roleMap[m.role] || esc(m.role)}</strong>
          <span class="mono">${esc(m.created_at)}</span>
        </div>
        <div>${bodyHtml}</div>
      </div>
    `;
  }).join('');

  const receiptHtml = receipts.length ? `
    <details style="margin-top:14px; border:1px solid var(--border); border-radius:10px; padding:10px 14px;">
      <summary style="cursor:pointer; font-weight:700; font-size:12.5px;">
        🔐 环外 Watchdog 已存证原子回执账本（共 ${receipts.length} 条确定性证据）
      </summary>
      <div style="margin-top:10px; overflow:auto;">
        <table>
          <thead><tr><th>工具名</th><th>证实 IP</th><th>证实账号</th><th>证实 MAC</th><th>耗时</th></tr></thead>
          <tbody>
            ${receipts.map(r => `
              <tr>
                <td class="mono">${esc(r.tool_name)}</td>
                <td class="mono">${esc((r.proved_ips || []).join(', ') || '—')}</td>
                <td class="mono">${esc((r.proved_accounts || []).join(', ') || '—')}</td>
                <td class="mono">${esc((r.proved_macs || []).join(', ') || '—')}</td>
                <td class="mono">${r.elapsed_ms} ms</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>
    </details>
  ` : '';

  document.getElementById('saRightBody').innerHTML = `
    ${chkHtml}
    ${msgHtml || '<div class="empty-hint">该工单尚无执行轨迹</div>'}
    ${receiptHtml}
  `;
}

function renderEnvAndWatchdog() {
  if (!saState) return;
  const prof = saState.env_profile || {};
  const planes = prof.data_planes || {};
  const topo = prof.topology_inference || {};
  const cgnat = topo.discovered_cgnat_egresses || [];
  const bras = topo.bras_devices || [];
  const wdEvents = saState.watchdog_events || [];
  const dsh = saState.dsh_framework || {};

  document.getElementById('saInspectorTitle').textContent = '🗺️ DeepSeek Harness 框架绑定 · 环境自主探测画像 & Watchdog 审计流';

  const dshCard = dsh.framework ? `
    <div class="card" style="margin-bottom:12px;">
      <div class="card-title">
        <span>🧩 智能体底座框架挂载状态：${esc(dsh.framework)}</span>
        <span class="badge ${dsh.python_sdk_loaded ? 'b-P2' : 'b-P3'}">${dsh.python_sdk_loaded ? 'Python SDK 已挂载' : 'SDK 未检测'}</span>
      </div>
      <div style="font-size:12.5px; line-height:1.7;">
        <div>• <strong>上游 DSH 源码库（零改动挂载）</strong>：<span class="mono">${esc(dsh.dsh_repo || '未找到')}</span></div>
        <div>• <strong>已挂载领域 Skills</strong>：${(dsh.skills || []).map(s => `<span class="badge b-tac">${esc(s)}</span>`).join(' ')} ｜ <strong>Claude-Code 兼容 (.mcp.json)</strong>：${dsh.claude_code_compatible ? '✅ 就绪' : '—'}</div>
        <div>• <strong>Cordis Overlay &amp; 护栏插件</strong>：<span class="mono">${esc((dsh.overlays || {}).web_and_headless_patch || '')}</span></div>
        <div>• <strong>原生 DSH Web 对话台一键启动</strong>：<code class="mono">${esc((dsh.launch_commands || {}).launch_dsh_web || '')}</code></div>
      </div>
    </div>
  ` : '';

  const planeCards = Object.entries(planes).map(([k, p]) => {
    const st = p.status || 'UNPROBED';
    const cls = st === 'ONLINE' ? 'b-P2' : (st === 'OFFLINE' ? 'b-P0' : 'b-P3');
    const tbls = (p.tables || []).map(t => {
      const bCls = t.status === 'ONLINE' ? 'b-P2' : (t.status === 'STALE' ? 'b-P1' : 'b-P3');
      return `<tr>
        <td class="mono">${esc(t.table)}</td>
        <td><span class="badge ${bCls}">${esc(t.status)}</span></td>
        <td class="mono">${t.rows_per_shard ?? t.rows ?? '—'}</td>
        <td class="mono">${esc(t.latest_time || '—')} ${t.lag_hours != null ? '(' + t.lag_hours + 'h前)' : ''}</td>
      </tr>`;
    }).join('');
    return `
      <div class="card" style="margin-bottom:12px;">
        <div class="card-title">
          <span class="mono">${esc(k)} · ${esc(p.endpoint || '')} ${p.host ? '(' + esc(p.host) + ')' : ''}</span>
          <span class="badge ${cls}">${esc(st)}</span>
        </div>
        ${tbls ? `<table><thead><tr><th>库表</th><th>健康状态</th><th>规模</th><th>最新采集时间</th></tr></thead><tbody>${tbls}</tbody></table>` : '<div style="font-size:12px;color:var(--text-3);">点击顶部「运行环境自主探测」扫描实时表结构与断流状态</div>'}
      </div>
    `;
  }).join('');

  const cgnatHtml = cgnat.length ? `
    <div class="card" style="margin-bottom:12px;">
      <div class="card-title"><span>🔬 NAT 扇入熵探针自动识别的活跃共享出口（Top ${cgnat.length}）</span><span class="sub">15 分钟实时采样窗口</span></div>
      <table>
        <thead><tr><th>公网出口 IP</th><th>15m 并发内网主机数</th><th>15m 并发 NAT 端口数</th><th>15m 流记录数</th><th>自推断角色</th></tr></thead>
        <tbody>
          ${cgnat.map(r => `<tr>
            <td class="mono"><strong>${esc(r.public_ip)}</strong></td>
            <td class="mono">${r.active_inner_hosts_15m}</td>
            <td class="mono">${r.active_nat_ports_15m}</td>
            <td class="mono">${r.flows_15m}</td>
            <td><span class="badge b-outbound">${esc(r.inferred_role)}</span></td>
          </tr>`).join('')}
        </tbody>
      </table>
    </div>
  ` : '';

  const advHtml = (prof.telemetry_advisories || []).map(a => `<div class="callout callout-NOTE">💡 ${esc(a)}</div>`).join('');

  const wdHtml = wdEvents.map(w => `
    <tr>
      <td class="mono">${esc(w.created_at)}</td>
      <td><span class="badge ${w.severity==='CRITICAL'?'b-P0':(w.severity==='WARNING'?'b-P1':'b-P2')}">${esc(w.kind)}</span></td>
      <td class="mono">${esc(w.target_id || '—')}</td>
      <td>${esc(w.detail)}</td>
    </tr>
  `).join('');

  document.getElementById('saRightBody').innerHTML = `
    <div style="font-size:12.5px; color:var(--text-3); margin-bottom:10px;">
      画像模式：<strong class="mono">${esc(prof.mode || '')}</strong> ｜ 生成时间：<span class="mono">${esc(prof.discovered_at || '')}</span>
      ${bras.length ? ` ｜ 在线 BRAS 网关：<strong>${bras.length}</strong> 台（如 ${esc(bras[0].device_name)} 在线会话 ${bras[0].online_sessions}）` : ''}
    </div>
    ${dshCard}
    ${advHtml}
    ${cgnatHtml}
    ${planeCards}
    <div class="card">
      <div class="card-title"><span>🛡️ 环外 Watchdog 独立监督审计日志</span><span class="sub">租约回收 · 断流预警 · 零幻觉证据核验</span></div>
      <table>
        <thead><tr><th>时间</th><th>事件类型</th><th>对象</th><th>监督详情</th></tr></thead>
        <tbody>${wdHtml || '<tr><td colspan="4">暂无记录</td></tr>'}</tbody>
      </table>
    </div>
  `;
}

function quickAskRouter(text) {
  document.getElementById('routerInput').value = text;
  sendRouterChat();
}

async function sendRouterChat() {
  const inp = document.getElementById('routerInput');
  const msg = inp.value.trim();
  if (!msg) return;
  inp.value = '';
  const btn = document.getElementById('btnRouterSend');
  btn.disabled = true; btn.textContent = '执行中…';
  document.getElementById('routerLatestReply').innerHTML = '<div class="sa-msg router">⏳ Router 正在调度隔离 Worker 执行多平面工具取证…</div>';
  try {
    const res = await fetch('/api/sa/chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message: msg }),
    });
    const out = await res.json();
    if (out.ticket_id) currentTicketId = out.ticket_id;
    if (out.mode === 'env_discovery') saRightTab = 'env';
    else if (out.ticket_id) saRightTab = 'ticket';
    await loadSuperAgent(true);
  } finally {
    btn.disabled = false; btn.textContent = '发送';
  }
}

async function sendTicketReply() {
  if (!currentTicketId) return;
  const inp = document.getElementById('ticketThreadInput');
  const msg = inp.value.trim();
  if (!msg) return;
  inp.value = '';
  await fetch('/api/sa/chat', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ message: msg, ticket_id: currentTicketId }),
  });
  await loadSuperAgent(true);
}

async function decideCheckpoint(cid, decision) {
  await fetch('/api/sa/checkpoint', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ checkpoint_id: cid, decision }),
  });
  await loadSuperAgent(true);
}

async function runEnvDiscovery() {
  const btn = document.getElementById('btnEnvDiscover');
  btn.disabled = true; btn.textContent = '🧭 正在探测三台服务器…';
  try {
    await fetch('/api/sa/discover', { method: 'POST' });
    saRightTab = 'env';
    await loadSuperAgent(true);
  } finally {
    btn.disabled = false; btn.textContent = '🧭 运行环境自主探测 (EnvAgent)';
  }
}

async function escalateReportToAgent(subject) {
  switchView('superagent', document.getElementById('navSuperAgentBtn'));
  document.getElementById('routerInput').value = `深度排查 ${subject} 的跨平面归属与 ATT&CK 攻击链`;
  await sendRouterChat();
}

/* --------------------------------------------------------------------------
 * Continuous Daily Operations & Scheduling Controller
 * -------------------------------------------------------------------------- */
let schedPollTimer = null;
let schedStateCache = null;

function fmtCountdown(sec) {
  if (sec == null) return '未启用定时';
  sec = Math.max(0, Number(sec || 0));
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  if (h > 0) return `${h} 小时 ${m} 分`;
  if (m > 0) return `${m} 分 ${s} 秒`;
  return `${s} 秒`;
}

const TRIG_LABELS = {
  scheduled: '每日定时',
  catchup: '停机回补',
  retry: '断流重试',
  manual: '手工触发',
};

const JOB_STATUS_BADGE = {
  running: ['b-P2', '运行中'],
  succeeded: ['b-ok', '已完成'],
  partial: ['b-P1', '部分完成'],
  failed: ['b-P0', '失败'],
  cancelled: ['b-P3', '已终止'],
};

function renderDailyScheduleBanner(sched, targetDay) {
  const el = document.getElementById('dailyScheduleBanner');
  const navDot = document.getElementById('schedNavDot');
  if (!el || !sched) return;
  const cfg = sched.config || {};
  const timing = sched.timing || {};
  const running = sched.running_job;
  const yLast = sched.yesterday_last_run;
  const yCnt = sched.yesterday_counts || {};

  if (navDot) {
    navDot.style.display = running ? 'inline-flex' : 'none';
  }
  el.hidden = false;

  if (running) {
    const lc = running.live_counts || {};
    const tot = lc.total || running.total_events || 0;
    const done = lc.done || running.processed_events || 0;
    const pct = tot > 0 ? Math.round((done / tot) * 100) : 0;
    el.innerHTML = `
      <div class="sched-banner-left">
        <span class="badge b-P2">⏳ 批次运行中</span>
        <span>正在处理 <strong class="mono">${esc(running.alert_date)}</strong>（${esc(TRIG_LABELS[running.trigger_type] || running.trigger_type)}）：已完成 <strong>${done.toLocaleString()}</strong> / ${tot.toLocaleString()} 条 (${pct}%) · 已耗时 ${Math.round(running.elapsed_sec || 0)}s</span>
      </div>
      <div class="sched-banner-actions">
        <button class="btn btn-primary" onclick="switchView('schedule', document.getElementById('navScheduleBtn'))">查看实时日志与进度 →</button>
      </div>`;
    ensureSchedPolling(true);
    return;
  }

  const lastSummary = yLast
    ? `｜昨日最近批次：<span class="badge ${(JOB_STATUS_BADGE[yLast.status] || ['b-P3'])[0]}">${esc((JOB_STATUS_BADGE[yLast.status] || ['', yLast.status])[1])}</span>（报告 ${yLast.reports_generated || 0} 份）`
    : (yCnt.total ? `｜昨日状态库已入库 ${yCnt.total.toLocaleString()} 条（待处理 ${(yCnt.pending || 0).toLocaleString()} 条）` : '');

  if (cfg.enabled) {
    el.innerHTML = `
      <div class="sched-banner-left">
        <span class="badge b-ok">⏱️ 连续定时已启用</span>
        <span>每日北京时间 <strong class="mono">${esc(cfg.run_time)}</strong> 自动处理前一日数据（下次执行：<span class="mono">${esc(timing.next_run_at || '')}</span>，约 ${esc(fmtCountdown(timing.countdown_sec))}后）${lastSummary}</span>
      </div>
      <div class="sched-banner-actions">
        <button class="btn" onclick="switchView('schedule', document.getElementById('navScheduleBtn'))">⚙️ 运行调度与台账</button>
      </div>`;
  } else {
    el.innerHTML = `
      <div class="sched-banner-left">
        <span class="badge b-P3">⚙️ 定时调度未启用</span>
        <span>当前为手工运行模式（可配置每日固定时刻自动处理前一日 <span class="mono">${esc(targetDay)}</span> 数据与漏跑回补）${lastSummary}</span>
      </div>
      <div class="sched-banner-actions">
        <button class="btn" onclick="triggerManualScheduleRun('')">▶️ 立即处理昨日</button>
        <button class="btn btn-primary" onclick="switchView('schedule', document.getElementById('navScheduleBtn'))">配置每日定时任务 →</button>
      </div>`;
  }
}

function ensureSchedPolling(active) {
  if (active && !schedPollTimer) {
    schedPollTimer = setInterval(() => {
      if (document.hidden) return;
      if (document.getElementById('view-schedule').classList.contains('active')) {
        loadSchedulePage(false);
      } else if (document.getElementById('view-overview').classList.contains('active')) {
        loadOverview();
      }
    }, 3000);
  } else if (!active && schedPollTimer) {
    clearInterval(schedPollTimer);
    schedPollTimer = null;
  }
}

function setSchedTimePreset(val) {
  const el = document.getElementById('scRunTime');
  if (el) el.value = val;
}

function populateScheduleForm(cfg) {
  document.getElementById('scEnabled').checked = Boolean(cfg.enabled);
  const b = document.getElementById('scEnabledBadge');
  b.className = 'badge ' + (cfg.enabled ? 'b-ok' : 'b-P3');
  b.textContent = cfg.enabled ? `已启用 (${cfg.run_time})` : '未启用';
  document.getElementById('scRunTime').value = cfg.run_time || '02:30';
  document.getElementById('scPreflightMode').value = cfg.skip_preflight ? 'skip' : 'strict';
  document.getElementById('scRetryOutage').checked = Boolean(cfg.retry_on_outage);
  document.getElementById('scRetryInterval').value = cfg.retry_interval_minutes ?? 30;
  document.getElementById('scMaxRetries').value = cfg.max_retries ?? 4;

  document.getElementById('scCatchupEnabled').checked = Boolean(cfg.catchup_enabled);
  document.getElementById('scCatchupDays').value = cfg.catchup_days ?? 3;
  document.getElementById('scUntilDone').value = cfg.until_done ? '1' : '0';
  document.getElementById('scBatchLimit').value = cfg.batch_limit ?? 50;
  document.getElementById('scConcurrency').value = cfg.concurrency ?? 4;
  document.getElementById('scMaxMinutes').value = cfg.until_done_max_minutes ?? 240;
  document.getElementById('scVerifyClaims').checked = Boolean(cfg.verify_claims);
  document.getElementById('scGraphEnabled').checked = Boolean(cfg.graph_enabled);
  document.getElementById('scGraphMinScore').value = cfg.graph_min_score ?? 60;

  const sevSet = new Set((cfg.severities || []).map(x => String(x).toUpperCase()));
  document.querySelectorAll('#scSevGroup input[type="checkbox"]').forEach(chk => {
    chk.checked = sevSet.has(chk.value);
  });
  const catSet = new Set((cfg.categories || []).map(x => String(x).toLowerCase()));
  document.querySelectorAll('#scCatGroup input[type="checkbox"]').forEach(chk => {
    chk.checked = catSet.has(chk.value);
  });

  document.getElementById('scPartitionByDate').checked = Boolean(cfg.partition_by_date);
  document.getElementById('scRetentionEnabled').checked = Boolean(cfg.retention_enabled);
  document.getElementById('scReportRetDays').value = cfg.report_retention_days ?? 90;
  document.getElementById('scStateRetDays').value = cfg.state_retention_days ?? 180;

  document.getElementById('scAutoReload').checked = Boolean(cfg.auto_reload_index);
  document.getElementById('scAutoSyncSa').checked = Boolean(cfg.auto_sync_sa);
  document.getElementById('scSaMinTier').value = cfg.sa_min_tier || 'P1';
  document.getElementById('scSaMaxTickets').value = cfg.sa_max_new_tickets ?? 12;
  document.getElementById('schedCfgUpdatedText').textContent = cfg.updated_at ? `上次保存：${cfg.updated_at}` : '';
}

function collectScheduleForm() {
  const sevs = Array.from(document.querySelectorAll('#scSevGroup input:checked')).map(x => x.value);
  const cats = Array.from(document.querySelectorAll('#scCatGroup input:checked')).map(x => x.value);
  return {
    enabled: document.getElementById('scEnabled').checked,
    run_time: document.getElementById('scRunTime').value || '02:30',
    skip_preflight: document.getElementById('scPreflightMode').value === 'skip',
    retry_on_outage: document.getElementById('scRetryOutage').checked,
    retry_interval_minutes: Number(document.getElementById('scRetryInterval').value || 30),
    max_retries: Number(document.getElementById('scMaxRetries').value || 4),
    catchup_enabled: document.getElementById('scCatchupEnabled').checked,
    catchup_days: Number(document.getElementById('scCatchupDays').value || 3),
    until_done: document.getElementById('scUntilDone').value === '1',
    batch_limit: Number(document.getElementById('scBatchLimit').value || 50),
    concurrency: Number(document.getElementById('scConcurrency').value || 4),
    until_done_max_minutes: Number(document.getElementById('scMaxMinutes').value || 240),
    severities: sevs,
    categories: cats,
    verify_claims: document.getElementById('scVerifyClaims').checked,
    graph_enabled: document.getElementById('scGraphEnabled').checked,
    graph_min_score: Number(document.getElementById('scGraphMinScore').value || 60),
    partition_by_date: document.getElementById('scPartitionByDate').checked,
    retention_enabled: document.getElementById('scRetentionEnabled').checked,
    report_retention_days: Number(document.getElementById('scReportRetDays').value || 90),
    state_retention_days: Number(document.getElementById('scStateRetDays').value || 180),
    auto_reload_index: document.getElementById('scAutoReload').checked,
    auto_sync_sa: document.getElementById('scAutoSyncSa').checked,
    sa_min_tier: document.getElementById('scSaMinTier').value,
    sa_max_new_tickets: Number(document.getElementById('scSaMaxTickets').value || 12),
  };
}

function renderPreflightStrip(pf) {
  const box = document.getElementById('schedPreflightStrip');
  if (!pf || !pf.items) {
    box.hidden = true;
    return;
  }
  box.hidden = false;
  const pills = pf.items.map(it => {
    const cls = it.ok ? 'b-ok' : (it.required ? 'b-P0' : 'b-P1');
    const tag = it.ok ? '正常' : (it.required ? '必需·断连' : '补充·未连');
    return `<span class="badge ${cls}" title="${esc(it.detail)}">${esc(it.name)}：${tag}</span>`;
  }).join(' ');
  box.innerHTML = `
    <div style="padding:9px 12px; border-radius:9px; background:var(--surface-2); border:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; font-size:12.5px;">
      <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;"><strong>数据源探活结果：</strong>${pills}</div>
      <span style="color:var(--text-3);">检测于 ${esc(pf.checked_at)} (${pf.elapsed_ms}ms)</span>
    </div>`;
}

function renderScheduleState(st, populateForm = false) {
  schedStateCache = st;
  const cfg = st.config || {};
  const timing = st.timing || {};
  const running = st.running_job;
  const yCnt = st.yesterday_counts || {};
  const yLast = st.yesterday_last_run;
  const arch = st.archive || {};
  const pf = st.preflight;

  const navDot = document.getElementById('schedNavDot');
  if (navDot) navDot.style.display = running ? 'inline-flex' : 'none';
  ensureSchedPolling(Boolean(running));

  document.getElementById('schedScopeSubtitle').textContent =
    `服务器北京时间 ${timing.now_beijing || ''} · 当前日切目标（T-1）：${timing.yesterday || ''} · 最近已完成归档日：${arch.latest_completed_date || '暂无'}`;

  const dateInput = document.getElementById('schedManualDate');
  if (dateInput && !dateInput.value && timing.yesterday) {
    dateInput.value = timing.yesterday;
  }
  document.getElementById('btnRunYesterday').textContent = `▶️ 立即处理昨日 (${timing.yesterday || 'T-1'})`;
  document.getElementById('btnCancelJob').style.display = running ? 'inline-flex' : 'none';
  document.getElementById('btnRunYesterday').disabled = Boolean(running);
  document.getElementById('btnRunCustomDate').disabled = Boolean(running);

  // 4 Top KPIs
  const schedVal = cfg.enabled ? `已开启 · ${cfg.run_time}` : '未开启（手动）';
  const schedSub = cfg.enabled
    ? `下次启动 ${timing.next_run_at || ''}（${fmtCountdown(timing.countdown_sec)}后）`
    : '勾选下方「启用每日定时自动处理」生效';

  let yStatusVal = '待启动';
  let yStatusColor = '';
  if (running && running.alert_date === timing.yesterday) {
    yStatusVal = '正在运行';
    yStatusColor = 'var(--primary)';
  } else if (timing.yesterday_satisfied) {
    yStatusVal = '已收敛完成';
    yStatusColor = 'var(--ok)';
  } else if (yLast && yLast.status === 'failed') {
    yStatusVal = '执行异常';
    yStatusColor = 'var(--p0)';
  }
  const ySub = yCnt.total
    ? `已处理 ${(yCnt.done || 0).toLocaleString()} / ${yCnt.total.toLocaleString()} 条 · 待处理 ${(yCnt.pending || 0).toLocaleString()}`
    : (yLast ? `最近状态：${(JOB_STATUS_BADGE[yLast.status] || ['', yLast.status])[1]}` : '昨日告警尚未拉取入库');

  const pfVal = pf ? (pf.ok ? '必需源全部正常' : `${pf.fatal_count} 个必需源异常`) : '点击下方探活';
  const pfColor = pf ? (pf.ok ? 'var(--ok)' : 'var(--p0)') : '';
  const pfSub = pf ? `最近探活 ${pf.checked_at.slice(11)} (${pf.elapsed_ms}ms)` : '支持日志库 / 认证库 / 设备库连通核验';

  const catchList = timing.pending_catchup_dates || [];
  const archVal = `${(arch.db_dates || []).length} 日 · ${(arch.total_reports_on_disk || 0).toLocaleString()} 份`;
  const archSub = catchList.length
    ? `回补窗口内待跑日期 ${catchList.length} 天 (${catchList.join(', ')})`
    : '回补窗口内无漏跑缺口';

  const kpis = [
    { label: '自动按天调度状态', val: schedVal, sub: schedSub, color: cfg.enabled ? 'var(--ok)' : '' },
    { label: `昨日批次 (${timing.yesterday || 'T-1'})`, val: yStatusVal, sub: ySub, color: yStatusColor },
    { label: '三路数据源健康度', val: pfVal, sub: pfSub, color: pfColor },
    { label: '连续归档与回补窗口', val: archVal, sub: archSub },
  ];
  document.getElementById('schedKpiGrid').innerHTML = kpis.map(k => `
    <div class="kpi-card">
      <div class="kpi-label">${esc(k.label)}</div>
      <div class="kpi-val" style="font-size:22px; ${k.color ? 'color:' + k.color : ''}">${esc(k.val)}</div>
      <div class="kpi-sub">${esc(k.sub)}</div>
    </div>
  `).join('');

  renderPreflightStrip(pf);

  // Active Running Job Monitor
  const activeBox = document.getElementById('schedActiveJobBox');
  if (running) {
    activeBox.hidden = false;
    const lc = running.live_counts || {};
    const tot = lc.total || running.total_events || 0;
    const done = lc.done || running.processed_events || 0;
    const pct = tot > 0 ? Math.min(100, Math.round((done / tot) * 100)) : 8;
    document.getElementById('schedActiveJobTitle').innerHTML =
      `<span class="badge b-P2">运行中</span> <strong>${esc(running.job_id)}</strong> · 目标告警日 <strong class="mono">${esc(running.alert_date)}</strong>（${esc(TRIG_LABELS[running.trigger_type] || running.trigger_type)}，第 ${running.attempt || 1} 次尝试）`;
    document.getElementById('schedActiveJobMeta').textContent =
      `PID=${running.pid || '-'} | 已完成 ${done.toLocaleString()} / ${tot.toLocaleString()} (${tot > 0 ? pct + '%' : '拉取降噪中'}) | 待人工 ${lc.needs_human || 0} | 耗时 ${Math.round(running.elapsed_sec || 0)}s`;
    document.getElementById('schedActiveProgressBar').style.width = `${pct}%`;
    const logBox = document.getElementById('schedLiveLogBox');
    logBox.textContent = running.log_tail || '正在初始化子进程…';
    logBox.scrollTop = logBox.scrollHeight;
  } else {
    activeBox.hidden = true;
  }

  if (populateForm) {
    populateScheduleForm(cfg);
  }

  // Recent Runs Table
  const runs = st.recent_runs || [];
  const wrap = document.getElementById('schedRunsTableWrap');
  if (!runs.length) {
    wrap.innerHTML = '<div class="empty-hint" style="padding:28px;">暂无批处理运行记录。可点击上方「立即处理昨日数据」或开启每日自动调度。</div>';
  } else {
    wrap.innerHTML = `
      <table class="history-table">
        <thead>
          <tr>
            <th>目标告警日</th>
            <th>任务 ID / 触发</th>
            <th>状态</th>
            <th>启动与耗时</th>
            <th>队列处理进度</th>
            <th>产物与联动结果</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody>
          ${runs.map(r => {
            const sb = JOB_STATUS_BADGE[r.status] || ['b-P3', r.status];
            const trig = TRIG_LABELS[r.trigger_type] || r.trigger_type;
            const errLine = r.error_msg ? `<div style="color:var(--p0); font-size:11.5px; margin-top:3px;">${esc(r.error_msg)}</div>` : '';
            return `
              <tr>
                <td class="mono"><strong>${esc(r.alert_date)}</strong></td>
                <td>
                  <div class="mono" style="font-size:12px;">${esc(r.job_id)}</div>
                  <div style="font-size:11.5px; color:var(--text-3);">${esc(trig)} · 第 ${r.attempt || 1} 次</div>
                </td>
                <td><span class="badge ${sb[0]}">${esc(sb[1])}</span>${r.is_outage ? ' <span class="badge b-P1">数据源断流</span>' : ''}${errLine}</td>
                <td class="mono" style="font-size:12px;">
                  <div>起：${esc(r.started_at)}</div>
                  <div style="color:var(--text-3);">${r.finished_at ? '止：' + esc(r.finished_at) : '进行中'} (${Math.round(r.elapsed_sec || 0)}s)</div>
                </td>
                <td style="font-size:12.5px;">
                  已完成 <strong>${(r.processed_events || 0).toLocaleString()}</strong> / ${(r.total_events || 0).toLocaleString()}
                  <div style="font-size:11.5px; color:var(--text-3);">剩余 ${(r.pending_events || 0).toLocaleString()} · 转人工 ${r.needs_human || 0}</div>
                </td>
                <td style="font-size:12px;">
                  <div>报告 <strong>${r.reports_generated || 0}</strong> 份${r.claims_checked ? ` · 认领核验 ${r.claims_checked} 条` : ''}</div>
                  <div style="color:var(--text-3);">SA 新建 ${r.sa_created || 0} / 并入 ${r.sa_merged || 0}${r.cleaned_files ? ` · 清理 ${r.cleaned_files} 文件` : ''}</div>
                </td>
                <td><button class="btn" onclick="openJobLogModal(${jsArg(r.job_id)})">查看日志</button></td>
              </tr>`;
          }).join('')}
        </tbody>
      </table>`;
  }
}

async function loadSchedulePage(populateForm = false) {
  const res = await fetch('/api/schedule/state');
  const st = await res.json();
  renderScheduleState(st, populateForm);
}

async function saveScheduleConfig() {
  const btn = document.getElementById('btnSaveSchedCfg');
  const fb = document.getElementById('schedSaveFeedback');
  btn.disabled = true;
  fb.textContent = '正在保存…';
  fb.style.color = 'var(--text-2)';
  try {
    const payload = collectScheduleForm();
    const res = await fetch('/api/schedule/config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const out = await res.json();
    if (!res.ok || !out.ok) {
      fb.style.color = 'var(--p0)';
      fb.textContent = '保存失败：' + (out.error || res.statusText);
      return;
    }
    fb.style.color = 'var(--ok)';
    fb.textContent = '√ 配置已持久化生效';
    if (out.state) renderScheduleState(out.state, true);
    loadOverview();
    setTimeout(() => { if (fb.textContent.includes('已持久化')) fb.textContent = ''; }, 4000);
  } finally {
    btn.disabled = false;
  }
}

async function resetScheduleDefaults() {
  const fb = document.getElementById('schedSaveFeedback');
  const res = await fetch('/api/schedule/config', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ reset_defaults: true }),
  });
  const out = await res.json();
  if (out.ok && out.state) {
    renderScheduleState(out.state, true);
    fb.style.color = 'var(--ok)';
    fb.textContent = '√ 已恢复推荐默认参数';
    loadOverview();
  }
}

async function triggerManualScheduleRun(alertDate) {
  const res = await fetch('/api/schedule/run', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ alert_date: alertDate || '' }),
  });
  const out = await res.json();
  if (!out.ok) {
    alert(out.error || '启动失败');
    return;
  }
  switchView('schedule', document.getElementById('navScheduleBtn'));
  await loadSchedulePage(false);
}

async function triggerCustomDateRun() {
  const d = (document.getElementById('schedManualDate').value || '').trim();
  if (!d) {
    alert('请先选择需要补跑的告警日期');
    return;
  }
  await triggerManualScheduleRun(d);
}

async function cancelScheduleRun() {
  const res = await fetch('/api/schedule/cancel', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({}),
  });
  const out = await res.json();
  if (!out.ok) {
    alert(out.error || '终止失败');
    return;
  }
  await loadSchedulePage(false);
}

async function runSchedulePreflight() {
  const btn = document.getElementById('btnProbeSources');
  btn.disabled = true;
  btn.textContent = '🩺 正在探活…';
  try {
    const res = await fetch('/api/schedule/preflight', { method: 'POST' });
    const pf = await res.json();
    renderPreflightStrip(pf);
    await loadSchedulePage(false);
  } finally {
    btn.disabled = false;
    btn.textContent = '🩺 立即探活三路数据源';
  }
}

async function previewScheduleRetention() {
  const outEl = document.getElementById('schedRetentionResult');
  outEl.textContent = '正在扫描超期数据…';
  const rDays = Number(document.getElementById('scReportRetDays').value || 90);
  const sDays = Number(document.getElementById('scStateRetDays').value || 180);
  const res = await fetch('/api/schedule/retention', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mode: 'preview', report_retention_days: rDays, state_retention_days: sDays }),
  });
  const data = await res.json();
  const p = data.preview || {};
  outEl.textContent = `预览结果：早于 ${p.report_cutoff_date} 的可清理报告文件 ${p.expired_report_files || 0} 个（${fmtBytes(p.expired_report_bytes || 0)}）；早于 ${p.state_cutoff_date} 的历史状态行 ${p.expired_event_rows || 0} 条。`;
}

async function applyScheduleRetention() {
  const rDays = Number(document.getElementById('scReportRetDays').value || 90);
  const sDays = Number(document.getElementById('scStateRetDays').value || 180);
  const outEl = document.getElementById('schedRetentionResult');
  outEl.textContent = '正在执行超期清理…';
  const res = await fetch('/api/schedule/retention', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mode: 'apply', report_retention_days: rDays, state_retention_days: sDays }),
  });
  const out = await res.json();
  outEl.textContent = `清理完成：已移除报告文件 ${out.deleted_report_files || 0} 个（释放 ${fmtBytes(out.freed_bytes || 0)}），历史事件行 ${out.deleted_event_rows || 0} 条。`;
  await loadSchedulePage(false);
}

async function manualSyncSaForDay() {
  const d = (document.getElementById('schedManualDate').value || dailyDate || '').trim();
  const btn = document.getElementById('btnSyncSaManual');
  btn.disabled = true;
  btn.textContent = '🤖 正在同步…';
  try {
    const res = await fetch('/api/schedule/sync_sa', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ alert_date: d }),
    });
    const out = await res.json();
    const fb = document.getElementById('schedSaveFeedback');
    if (out.ok) {
      fb.style.color = 'var(--ok)';
      fb.textContent = `√ 已同步 ${out.alert_date} 至 Super-Agent：新建 ${out.created} 单，并入 ${out.merged_existing} 单（幂等跳过 ${out.skipped_synced} 项）`;
      refreshSaBadgeOnly();
    } else {
      fb.style.color = 'var(--p0)';
      fb.textContent = '同步失败：' + (out.error || '');
    }
  } finally {
    btn.disabled = false;
    btn.textContent = '🤖 同步选定日期至 Super-Agent';
  }
}

async function openJobLogModal(jobId) {
  const res = await fetch('/api/schedule/job?id=' + encodeURIComponent(jobId));
  if (!res.ok) return;
  const data = await res.json();
  const j = data.job || {};
  document.getElementById('jobLogDialogTitle').textContent = `任务日志 · ${j.job_id} (${j.alert_date})`;
  document.getElementById('jobLogMeta').textContent =
    `触发方式：${TRIG_LABELS[j.trigger_type] || j.trigger_type} ｜ 状态：${j.status} ｜ 启动：${j.started_at} ｜ 结束：${j.finished_at || '运行中'} ｜ 耗时：${Math.round(j.elapsed_sec || 0)}s`;
  document.getElementById('jobLogContent').textContent = j.log_tail || j.error_msg || '暂无日志记录';
  document.getElementById('jobLogDialog').showModal();
}

function loadPathView() {
  if (location.pathname === '/history') {
    switchView('history', document.getElementById('navHistoryBtn'), true, false);
  } else if (location.pathname === '/ip-classification') {
    syncIpClassFromUrl();
    switchView('ipclass', document.getElementById('navIpClassBtn'), true, false);
  } else if (location.pathname === '/schedule') {
    switchView('schedule', document.getElementById('navScheduleBtn'), true, false);
  } else {
    switchView('overview', document.querySelector('.nav-tab'), true, false);
  }
}

loadPathView();
loadOverview();
window.addEventListener('popstate', loadPathView);
setInterval(() => {
  if (document.hidden) return;
  const day = new Intl.DateTimeFormat('sv-SE', {timeZone:'Asia/Shanghai'}).format(Date.now() - 86400000);
  if (document.getElementById('view-overview').classList.contains('active') || day !== dailyDate) {
    const changed = day !== dailyDate;
    loadOverview().then(() => {
      if (!changed) return;
      if (document.getElementById('view-reports').classList.contains('active')) loadReports(1);
      if (document.getElementById('view-chains').classList.contains('active')) loadChains(1);
      if (document.getElementById('view-history').classList.contains('active')) loadHistoryPage();
    });
  }
}, 60000);
refreshSaBadgeOnly();
</script>
</body>
</html>
"""


@app.get("/")
@app.get("/history")
@app.get("/schedule")
def index():
    return render_template_string(INDEX_HTML)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="攻击溯源与跨阶段攻击链可视化平台")
    parser.add_argument("--host", default="127.0.0.1", help="监听地址，默认 127.0.0.1")
    parser.add_argument("--port", type=int, default=5050, help="监听端口，默认 5050")
    parser.add_argument("--dir", default=config.REPORT_DIR, help="报告目录（默认 behavior_report）")
    parser.add_argument("--db", default=config.STATE_DB, help="SQLite 状态库路径（默认 state.db）")
    parser.add_argument("--snapshot", action="store_true", help="展示固定快照，不自动重建索引或启动后台调度")
    parser.add_argument("--self-test", action="store_true", help="构建索引并校验全部 API 接口后退出")
    args = parser.parse_args(argv)

    _STATE["report_dir"] = str(Path(args.dir).resolve())
    _STATE["db_path"] = str(Path(args.db).resolve())
    _STATE["auto_refresh_index"] = not args.snapshot
    reload_index()

    st = _STATE["stats"]
    print(f"[√] 索引加载完成（耗时 {st['index_ms']} ms）："
          f"报告 {st['report_total']} 份（P0={st['by_tier']['P0']}, P1={st['by_tier']['P1']}），"
          f"攻击链 {st['chain_total']} 条（失陷闭环/高危驻留 {st['closed_loop_chains']} 条）")

    if args.self_test:
        with app.test_client() as client:
            r1 = client.get("/api/overview")
            assert r1.status_code == 200 and r1.get_json()["stats"]["report_total"] >= 0
            r2 = client.get("/api/reports?tier=P0")
            assert r2.status_code == 200
            items = r2.get_json()["items"]
            if items:
                r3 = client.get("/api/report_detail?id=" + items[0]["id"])
                assert r3.status_code == 200 and len(r3.get_json()["markdown"]) > 20
            r4 = client.get("/api/chains?archetype=compromise_closed_loop")
            assert r4.status_code == 200
            r5 = client.get("/")
            assert r5.status_code == 200 and 'href="/favicon.svg?v=2"' in r5.get_data(as_text=True)
            r6 = client.get("/api/sa/state")
            assert r6.status_code == 200 and r6.get_json()["summary"]["tickets_total"] > 0
            r7 = client.get("/favicon.svg")
            assert r7.status_code == 200 and "image/svg+xml" in r7.content_type
            r8 = client.get("/favicon.ico")
            assert r8.status_code == 200 and len(r8.data) > 100
            r9 = client.get("/ip-classification")
            assert r9.status_code == 200 and 'id="view-ipclass"' in r9.get_data(as_text=True)
            r10 = client.get("/schedule")
            assert r10.status_code == 200 and 'id="view-schedule"' in r10.get_data(as_text=True)
            r11 = client.get("/api/schedule/state")
            assert r11.status_code == 200 and "run_time" in r11.get_json()["config"]
        print("[√] Web 平台 API 与页面渲染自测全部通过")
        return 0

    if not args.snapshot:
        get_scheduler().start_daemon(poll_seconds=15.0)
    print(f"[*] 访问地址: http://{args.host}:{args.port}")
    app.run(host=args.host, port=args.port, debug=False, threaded=True)
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())
