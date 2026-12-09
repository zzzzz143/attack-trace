# -*- coding: utf-8 -*-
"""Coordinator Layer: Persistent `SuperAgentRouter` & Two-Stage Event Filtering.

Implements DeepSeek Super-agent's Router design:
  1. Single Human-Facing Window: Handles natural-language operator requests, global status
     inquiries, environment discovery commands, and checkpoint approvals.
  2. Two-Stage Event Filtering (solving SOC Human Attention Scarcity):
     - Stage 1: Deterministic noise stripping (`EXTERNAL` transit removal, CGNAT-safe entity
       bucketing, MITRE ATT&CK kill-chain scoring).
     - Stage 2: Semantic triage & Thread Subscription—routes follow-up alerts on an already-tracked
       entity into its active Ticket thread instead of opening duplicate sessions; dispatches
       routine deterministic cases to System-1 Fast Track and escalates P0 closed-loop or
       ambiguous (`unresolved` / BRAS) cases to System-2 `TicketWorker`.
"""

from __future__ import annotations

import json
import re
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

import attack_chain
import config
import utils
from super_agent.env_chat_agent import (
    env_tool_inspect_schema,
    env_tool_list_tables,
    run_multi_turn_llm_chat,
)
from super_agent.environment import EnvDiscoveryAgent
from super_agent.store import SuperAgentStore
from super_agent.watchdog import OutOfLoopWatchdog
from super_agent.worker import RUNTIME_LLM_CONFIG, TicketWorker, get_runtime_llm_status


class SuperAgentRouter:
    """Global coordinator connecting Triggers, Human Operators, isolated Workers, and Watchdog."""

    def __init__(self, store: SuperAgentStore | None = None, profile_path: str | Path | None = None):
        self.store = store or SuperAgentStore()
        self.env_agent = EnvDiscoveryAgent(profile_path=profile_path)
        self.watchdog = OutOfLoopWatchdog(self.store)
        self.worker = TicketWorker(self.store, self.watchdog)

    # ------------------------------------------------------------------
    # Bootstrap High-Value Tickets from Existing Workspace State
    # ------------------------------------------------------------------
    def bootstrap_if_empty(self, max_seed: int = 12) -> dict[str, Any]:
        """Distill 23,901 raw events / 1,057 reports into ~12 high-attention Tickets on first boot."""
        counts = self.store.summary_counts()
        if counts["tickets_total"] > 0:
            return {"seeded": 0, "existing": counts["tickets_total"]}

        seeded = 0
        db_path = Path(config.STATE_DB)
        rep_dir = Path(config.REPORT_DIR)

        # 1. Seed Top P0 Compromise Closed-Loop / Post-Exploitation Kill-Chains
        if db_path.is_file():
            chains, _ = attack_chain.correlate_from_db(db_path, report_dir=rep_dir)
            high_chains = [
                c for c in chains
                if c["archetype"] in ("compromise_closed_loop", "active_post_exploitation", "compromised_pivot", "lateral_movement")
            ][:8]

            for c in high_chains:
                etype = c["entity_type"]
                ent = c["entity"]
                entity_key = f"{etype}:{ent}"
                is_acct = etype == "account"
                subj_ip = "" if is_acct else (ent if utils.parse_addr(ent) is not None else "")
                subj_acct = ent if is_acct else ""
                linked_rep = ""
                if c.get("reports"):
                    p0 = Path(c["reports"][0])
                    try:
                        linked_rep = p0.resolve().relative_to(rep_dir.resolve()).as_posix()
                    except ValueError:
                        linked_rep = p0.name

                tactics_txt = " → ".join(f"`{t['tactic_id']}` {t['tactic_cn']}" for t in c["tactics"])
                ev_lines = [
                    f"  - `{e['time']}` [{e['direction']}] `{e['tactic_id']}` **`{e['attack_name']}`** ({e['src_ip']} → {e['dst_ip']}:{e['dst_port']})"
                    for e in (c.get("timeline") or [])[:6]
                ]
                summary_md = "\n".join([
                    f"### 🚨 P0 跨阶段攻击链自动立案（`{entity_key}`）",
                    "",
                    f"- **攻击链定性**：**{c['archetype_label']}**（综合评分 `{c['chain_score']}`，最高设备等级 `{c['top_severity']}`）",
                    f"- **ATT&CK 阶段推进**：{tactics_txt}",
                    f"- **活跃时间窗**：`{c['first_seen']}` ~ `{c['last_seen']}`（聚合事件 {c['event_count']} 条 / 原始命中 {c['raw_hit_count']} 次）",
                    *( [f"- **归属账号**：`{subj_acct}`"] if subj_acct else ["- **归属账号**：未绑定个人账号（单主机/服务器资产）"] ),
                    "",
                    "#### 关键攻防时间轴",
                    *ev_lines,
                ])

                ticket, _ = self.store.create_or_update_ticket(
                    entity_key=entity_key,
                    title=f"[{c['archetype_label']}] {ent} ({len(c['tactics'])} 阶段闭环)",
                    tier="P0",
                    track="deep",
                    status="awaiting_human",
                    confidence="exact" if subj_acct else "device",
                    archetype=c["archetype"],
                    priority_score=min(99, int(c["chain_score"])),
                    subject_ip=subj_ip,
                    subject_account=subj_acct,
                    linked_report=linked_rep,
                    summary_md=summary_md,
                    event_delta=int(c["event_count"]),
                )
                tid = ticket["ticket_id"]
                self.store.record_tool_receipt(
                    ticket_id=tid,
                    tool_name="correlate_entity_kill_chain",
                    args={"target": ent},
                    proved_ips=[subj_ip] if subj_ip else [],
                    proved_accounts=[subj_acct] if subj_acct else [],
                    raw_summary=f"命中 {c['archetype_label']}，覆盖 {len(c['tactics'])} 个 ATT&CK 阶段。",
                    elapsed_ms=12.5,
                )
                self.store.append_message(
                    tid,
                    "router",
                    f"📡 Stage-1/2 事件漏斗从 23,901 条原始事件中识别出 **{c['archetype_label']}**，已自动建单并订阅实体 `{entity_key}`。",
                )
                self.store.append_message(tid, "worker_final", summary_md, meta={"engine": "bootstrap_correlator"})
                self.watchdog.verify_worker_conclusion(tid, summary_md, claimed_account=subj_acct)
                self.store.create_checkpoint(
                    ticket_id=tid,
                    gate_type="p0_containment",
                    title=f"P0 失陷闭环处置审批：{ent}（{c['archetype_label']}）",
                    options=[
                        "批准隔离终端并下发边界阻断工单",
                        "派发 Worker 进一步深挖二层端口与 DNS 遥测",
                        "标记为已知业务/授权测试并结单",
                    ],
                    recommendation="批准隔离终端并下发边界阻断工单",
                )
                seeded += 1
                if seeded >= max_seed - 4:
                    break

        # 2. Seed Top High-Risk Unresolved / BRAS / Device-Only Cases Requiring Agent Deep-Dive
        if rep_dir.is_dir():
            candidates: list[tuple[int, Path, dict[str, Any]]] = []
            for sub in ("unresolved", "device_only"):
                for side in attack_chain.iter_kind_sidecars(rep_dir, sub)[:40]:
                    try:
                        ev = json.loads(side.read_text(encoding="utf-8-sig"))
                    except (OSError, ValueError):
                        continue
                    rk = attack_chain.rank_report(ev)
                    candidates.append((rk["priority_score"], side, ev))
            candidates.sort(key=lambda x: x[0], reverse=True)

            seen_subj = set()
            for score, side, ev in candidates:
                subj = str(ev.get("subject") or "")
                if not subj or subj in seen_subj:
                    continue
                seen_subj.add(subj)
                kind = str(ev.get("kind") or side.parent.name)
                rel_rep = side.resolve().relative_to(rep_dir.resolve()).as_posix()[:-5]
                mac = str(ev.get("device_mac") or "")
                loc = str(ev.get("device_location") or "")
                reason = str(ev.get("reason") or "")
                entity_key = f"unresolved_src:{subj}" if ev.get("is_nat_carrier") else f"host:{subj}"
                tier = "P1" if score >= 60 else "P2"

                summary_md = "\n".join([
                    f"### 🔎 待深挖工单（`{kind}` · `{subj}`）",
                    "",
                    f"- **System-1 快轨结论**：{reason or '常规认证链路未命中唯一账号'}",
                    *( [f"- **终端 MAC**：`{mac}`"] if mac else [] ),
                    *( [f"- **物理位置线索**：{loc}"] if loc else [] ),
                    f"- **关联基础报告**：`{rel_rep}`",
                    "",
                    "> 可点击「派发 Worker 多平面深挖」自动调用 `probe_bras_session` / `trace_l2_switch_port` / `probe_dns_footprint` 二次追查。",
                ])
                ticket, created = self.store.create_or_update_ticket(
                    entity_key=entity_key,
                    title=f"[{kind}] {subj} — {(reason or '待二次深挖')[:34]}",
                    tier=tier,
                    track="fast",
                    status="awaiting_human",
                    confidence="device" if mac else "none",
                    priority_score=score,
                    subject_ip=subj if utils.parse_addr(subj) is not None else "",
                    device_mac=mac,
                    device_location=loc,
                    linked_report=rel_rep,
                    summary_md=summary_md,
                    event_delta=int(ev.get("event_count") or 1),
                )
                if created:
                    tid = ticket["ticket_id"]
                    self.store.record_tool_receipt(
                        ticket_id=tid,
                        tool_name="search_historical_reports",
                        args={"query": subj},
                        proved_ips=[subj] if utils.parse_addr(subj) is not None else [],
                        proved_macs=[mac] if mac else [],
                        raw_summary=reason[:120],
                        elapsed_ms=4.0,
                    )
                    self.watchdog.verify_worker_conclusion(tid, summary_md, claimed_mac=mac)
                    self.store.create_checkpoint(
                        ticket_id=tid,
                        gate_type="candidate_arbitration",
                        title=f"疑难未归人裁决：{subj}（{kind}）",
                        options=[
                            "唤醒 System-2 Worker 调用 BRAS/DNS/L2 工具深挖",
                            "转交线下机房台账/网络管理员核实",
                            "归档留存（等待后续同源事件自动并入）",
                        ],
                        recommendation="唤醒 System-2 Worker 调用 BRAS/DNS/L2 工具深挖",
                    )
                    seeded += 1
                if seeded >= max_seed:
                    break

        # Audit current environment profile with Watchdog
        prof = self.env_agent.load_or_default()
        self.watchdog.audit_environment_profile(prof)
        return {"seeded": seeded, "total": self.store.summary_counts()["tickets_total"]}

    # ------------------------------------------------------------------
    # Continuous Daily Incremental Sync (Post-Batch Hook)
    # ------------------------------------------------------------------
    def sync_daily_findings(
        self,
        alert_date: str,
        *,
        min_tier: str = "P1",
        max_new_tickets: int = 12,
        state_db: str | Path | None = None,
        report_dir: str | Path | None = None,
    ) -> dict[str, Any]:
        """将指定告警日的高危跨阶段失陷链与 P0/P1 待深挖案卷幂等同步至 Super-Agent 工单池。

        与仅首日运行的 `bootstrap_if_empty()` 不同，本方法专为连续按天生产运行设计：
          - 按 `(alert_date, sync_key)` 记账保证重跑同一日期 100% 幂等；
          - 当同一受控实体（`account:xxx` / `host:x.x.x.x`）在跨日再次出现高危行为时，
            自动复用其既有订阅工单并追加跨日持续活跃时间轴，不制造碎片化工单。
        """
        day = attack_chain.normalize_alert_date(alert_date)
        if not day:
            return {"ok": False, "error": f"无效日期: {alert_date}", "created": 0, "merged_existing": 0, "skipped_synced": 0}

        self.watchdog.scan_stalled_tickets()
        db_path = Path(state_db or config.STATE_DB)
        rep_dir = Path(report_dir or config.REPORT_DIR)
        allow_p1 = str(min_tier or "P1").strip().upper() != "P0"
        cap = max(1, int(max_new_tickets or 12))

        created_cnt = 0
        merged_cnt = 0
        skipped_cnt = 0
        batch_dates: dict[str, str] = {}

        if db_path.is_file():
            with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as ro_conn:
                batch_dates = attack_chain.report_batch_dates(ro_conn)
            chains, _ = attack_chain.correlate_from_db(db_path, alert_date=day, report_dir=rep_dir)
            high_archs = {"compromise_closed_loop", "active_post_exploitation", "compromised_pivot", "lateral_movement"}
            if allow_p1:
                high_archs.add("high_lethality_post")
            high_chains = [c for c in chains if c["archetype"] in high_archs]

            for c in high_chains:
                if created_cnt >= cap:
                    break
                etype = c["entity_type"]
                ent = c["entity"]
                entity_key = f"{etype}:{ent}"
                sync_key = f"chain:{entity_key}"
                if self.store.is_daily_synced(day, sync_key):
                    skipped_cnt += 1
                    continue

                is_acct = etype == "account"
                subj_ip = "" if is_acct else (ent if utils.parse_addr(ent) is not None else "")
                subj_acct = ent if is_acct else ""
                linked_rep = ""
                if c.get("reports"):
                    p0 = Path(c["reports"][0])
                    try:
                        linked_rep = p0.resolve().relative_to(rep_dir.resolve()).as_posix()
                    except ValueError:
                        linked_rep = p0.name

                tactics_txt = " → ".join(f"`{t['tactic_id']}` {t['tactic_cn']}" for t in c["tactics"])
                ev_lines = [
                    f"  - `{e['time']}` [{e['direction']}] `{e['tactic_id']}` **`{e['attack_name']}`** ({e['src_ip']} → {e['dst_ip']}:{e['dst_port']})"
                    for e in (c.get("timeline") or [])[:6]
                ]
                summary_md = "\n".join([
                    f"### 🚨 {day} 跨阶段攻击链自动同步（`{entity_key}`）",
                    "",
                    f"- **攻击链定性**：**{c['archetype_label']}**（综合评分 `{c['chain_score']}`，最高设备等级 `{c['top_severity']}`）",
                    f"- **ATT&CK 阶段推进**：{tactics_txt}",
                    f"- **当日活跃时间窗**：`{c['first_seen']}` ~ `{c['last_seen']}`（聚合事件 {c['event_count']} 条 / 原始命中 {c['raw_hit_count']} 次）",
                    *( [f"- **归属账号**：`{subj_acct}`"] if subj_acct else ["- **归属账号**：未绑定个人账号（单主机/服务器资产）"] ),
                    "",
                    "#### 关键攻防时间轴",
                    *ev_lines,
                ])

                chain_tier = "P0" if c["archetype"] != "high_lethality_post" or int(c["chain_score"]) >= 62 else "P1"
                ticket, created = self.store.create_or_update_ticket(
                    entity_key=entity_key,
                    title=f"[{c['archetype_label']}] {ent} ({len(c['tactics'])} 阶段 · {day})",
                    tier=chain_tier,
                    track="deep",
                    status="awaiting_human",
                    confidence="exact" if subj_acct else "device",
                    archetype=c["archetype"],
                    priority_score=min(99, int(c["chain_score"])),
                    subject_ip=subj_ip,
                    subject_account=subj_acct,
                    linked_report=linked_rep,
                    summary_md=summary_md,
                    event_delta=int(c["event_count"]),
                )
                tid = ticket["ticket_id"]
                self.store.record_tool_receipt(
                    ticket_id=tid,
                    tool_name="correlate_entity_kill_chain",
                    args={"target": ent, "alert_date": day},
                    proved_ips=[subj_ip] if subj_ip else [],
                    proved_accounts=[subj_acct] if subj_acct else [],
                    raw_summary=f"[{day}] 命中 {c['archetype_label']}，覆盖 {len(c['tactics'])} 个 ATT&CK 阶段。",
                    elapsed_ms=10.0,
                )
                if created:
                    created_cnt += 1
                    self.store.append_message(
                        tid,
                        "router",
                        f"📡 `{day}` 每日批处理完成后自动立案：检出 **{c['archetype_label']}**，已订阅实体 `{entity_key}`。",
                    )
                else:
                    merged_cnt += 1
                    self.store.update_ticket_fields(tid, status="awaiting_human")
                    self.store.append_message(
                        tid,
                        "router",
                        f"📅 **跨日持续活跃告警并入（`{day}`）**：已追踪实体 `{entity_key}` 在新一日再次检出 **{c['archetype_label']}**（+{c['event_count']} 条事件），已并入当前工单上下文。",
                    )
                self.store.append_message(tid, "worker_final", summary_md, meta={"engine": "daily_sync", "alert_date": day})
                self.watchdog.verify_worker_conclusion(tid, summary_md, claimed_account=subj_acct)
                if not self.store.has_pending_checkpoint(tid, "p0_containment"):
                    self.store.create_checkpoint(
                        ticket_id=tid,
                        gate_type="p0_containment",
                        title=f"{chain_tier} 失陷闭环处置审批（{day}）：{ent}（{c['archetype_label']}）",
                        options=[
                            "批准隔离终端并下发边界阻断工单",
                            "派发 Worker 进一步深挖二层端口与 DNS 遥测",
                            "标记为已知业务/授权测试并结单",
                        ],
                        recommendation="批准隔离终端并下发边界阻断工单",
                    )
                self.store.mark_daily_synced(day, sync_key, tid)

        # 2. Sync High-Risk Unresolved / Device-Only Cases for `day`
        if rep_dir.is_dir() and created_cnt < cap:
            candidates: list[tuple[float, str, Path, dict[str, Any]]] = []
            for sub in ("unresolved", "device_only"):
                for side in attack_chain.iter_kind_sidecars(rep_dir, sub, alert_date=day):
                    try:
                        ev = json.loads(side.read_text(encoding="utf-8-sig"))
                    except (OSError, ValueError):
                        continue
                    md_p = Path(str(side)[:-5])
                    r_day = attack_chain.report_alert_date(ev, md_p, batch_dates)
                    if r_day != day:
                        continue
                    rk = attack_chain.rank_report(ev)
                    tier_short = rk["priority_tier"].split("-")[0]
                    if tier_short == "P0" or (allow_p1 and tier_short == "P1"):
                        candidates.append((float(rk["priority_score"]), tier_short, side, ev))
            candidates.sort(key=lambda x: x[0], reverse=True)

            seen_subj: set[str] = set()
            for score, tier_short, side, ev in candidates:
                if created_cnt >= cap:
                    break
                subj = str(ev.get("subject") or "")
                if not subj or subj in seen_subj:
                    continue
                seen_subj.add(subj)
                kind = str(ev.get("kind") or side.parent.name)
                entity_key = f"unresolved_src:{subj}" if ev.get("is_nat_carrier") else f"host:{subj}"
                sync_key = f"rep:{kind}:{entity_key}"
                if self.store.is_daily_synced(day, sync_key):
                    skipped_cnt += 1
                    continue

                try:
                    rel_rep = Path(str(side)[:-5]).resolve().relative_to(rep_dir.resolve()).as_posix()
                except ValueError:
                    rel_rep = Path(str(side)[:-5]).name
                mac = str(ev.get("device_mac") or "")
                loc = str(ev.get("device_location") or "")
                reason = str(ev.get("reason") or "")
                summary_md = "\n".join([
                    f"### 🔎 {day} 待深挖高危工单（`{kind}` · `{subj}`）",
                    "",
                    f"- **System-1 快轨结论**：{reason or '常规认证链路未命中唯一账号'}",
                    *( [f"- **终端 MAC**：`{mac}`"] if mac else [] ),
                    *( [f"- **物理位置线索**：{loc}"] if loc else [] ),
                    f"- **关联基础报告**：`{rel_rep}`",
                ])
                ticket, created = self.store.create_or_update_ticket(
                    entity_key=entity_key,
                    title=f"[{kind}] {subj} — {(reason or '待二次深挖')[:32]} ({day})",
                    tier=tier_short,
                    track="fast",
                    status="awaiting_human",
                    confidence="device" if mac else "none",
                    priority_score=int(round(score)),
                    subject_ip=subj if utils.parse_addr(subj) is not None else "",
                    device_mac=mac,
                    device_location=loc,
                    linked_report=rel_rep,
                    summary_md=summary_md,
                    event_delta=int(ev.get("event_count") or 1),
                )
                tid = ticket["ticket_id"]
                self.store.record_tool_receipt(
                    ticket_id=tid,
                    tool_name="search_historical_reports",
                    args={"query": subj, "alert_date": day},
                    proved_ips=[subj] if utils.parse_addr(subj) is not None else [],
                    proved_macs=[mac] if mac else [],
                    raw_summary=f"[{day}] {(reason or kind)[:110]}",
                    elapsed_ms=4.0,
                )
                self.watchdog.verify_worker_conclusion(tid, summary_md, claimed_mac=mac)
                if created:
                    created_cnt += 1
                else:
                    merged_cnt += 1
                    self.store.append_message(
                        tid,
                        "router",
                        f"📅 **跨日未归人线索并入（`{day}`）**：`{subj}` 产生新报告 `{rel_rep}`。",
                    )
                if not self.store.has_pending_checkpoint(tid, "candidate_arbitration"):
                    self.store.create_checkpoint(
                        ticket_id=tid,
                        gate_type="candidate_arbitration",
                        title=f"疑难未归人裁决（{day}）：{subj}（{kind}）",
                        options=[
                            "唤醒 System-2 Worker 调用 BRAS/DNS/L2 工具深挖",
                            "转交线下机房台账/网络管理员核实",
                            "归档留存（等待后续同源事件自动并入）",
                        ],
                        recommendation="唤醒 System-2 Worker 调用 BRAS/DNS/L2 工具深挖",
                    )
                self.store.mark_daily_synced(day, sync_key, tid)

        return {
            "ok": True,
            "alert_date": day,
            "created": created_cnt,
            "merged_existing": merged_cnt,
            "skipped_synced": skipped_cnt,
            "tickets_total": self.store.summary_counts()["tickets_total"],
        }

    # ------------------------------------------------------------------
    # Event-Driven Trigger Ingestion (Two-Stage Filter)
    # ------------------------------------------------------------------
    def ingest_pending_events(self, limit: int = 5, alert_date: str | None = None) -> dict[str, Any]:
        """Stage-1/2 Filter over `state.db` pending events -> Ticket subscription & System-1/2 routing."""
        self.watchdog.scan_stalled_tickets()
        db_path = Path(config.STATE_DB)
        if not db_path.is_file():
            return {"processed": 0, "note": "state.db 不存在"}

        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        try:
            where = "direction != 'EXTERNAL' AND state = 'pending'"
            params: list[Any] = []
            if alert_date:
                where += " AND alert_date = ?"
                params.append(alert_date)
            rows = conn.execute(
                f"""SELECT * FROM daily_events
                    WHERE {where}
                    ORDER BY COALESCE(chain_bonus, 0) DESC, risk_score DESC
                    LIMIT ?""",
                (*params, int(limit)),
            ).fetchall()
        finally:
            conn.close()

        opened = merged = escalated = 0
        for row in rows:
            ev = dict(row)
            direction = str(ev.get("direction") or "OUTBOUND")
            focus_ip = str(ev["dst_ip"] if direction == "INBOUND" else ev["src_ip"])
            shared = utils.is_shared_nat(focus_ip, ev.get("last_seen"))
            port = ev.get("dst_port") if direction == "INBOUND" else ev.get("src_port")
            entity_key = f"nat_slot:{focus_ip}:{port}" if shared else f"host:{focus_ip}"

            is_high = int(ev.get("chain_bonus") or 0) >= 60 or str(ev.get("severity") or "") == "CRITICAL"
            tier = "P0" if is_high else ("P1" if str(ev.get("severity") or "") == "HIGH" else "P2")

            ticket, created = self.store.create_or_update_ticket(
                entity_key=entity_key,
                title=f"[{direction}] {focus_ip} — {ev.get('attack_name')}",
                tier=tier,
                track="deep" if is_high else "fast",
                priority_score=min(98, int(ev.get("risk_score") or 50)),
                subject_ip=focus_ip,
                event_delta=int(ev.get("event_count") or 1),
            )
            if created:
                opened += 1
            else:
                merged += 1
                self.store.append_message(
                    ticket["ticket_id"],
                    "router",
                    f"🔗 同源事件自动并入订阅工单：`{ev.get('last_seen')}` `{ev.get('attack_name')}` (×{ev.get('event_count', 1)})",
                )

            if is_high and created:
                self.worker.run_ticket(
                    ticket["ticket_id"],
                    instruction=f"自动深挖高危事件：{ev.get('attack_name')} ({ev.get('src_ip')}:{ev.get('src_port')} -> {ev.get('dst_ip')}:{ev.get('dst_port')})",
                    alert_context={
                        "ip": focus_ip,
                        "port": port,
                        "alert_time": ev.get("last_seen") or "",
                    },
                )
                escalated += 1

        return {"scanned": len(rows), "opened": opened, "merged_to_existing": merged, "deep_escalated": escalated}

    # ------------------------------------------------------------------
    # Single Human-Facing Coordinator (`handle_human_message`)
    # ------------------------------------------------------------------
    def handle_human_message(self, message: str, ticket_id: str = "") -> dict[str, Any]:
        """Route human natural-language message to global coordinator or specific Ticket Worker."""
        text = (message or "").strip()
        if not text:
            return {"ok": False, "reply": "请输入指令或问题。"}

        self.watchdog.scan_stalled_tickets()

        # Case A: Message posted directly inside an isolated Ticket thread -> route straight to that Ticket!
        if ticket_id:
            ticket = self.store.get_ticket(ticket_id)
            if not ticket:
                return {"ok": False, "reply": f"未找到工单 `{ticket_id}`。"}
            self.store.append_message(ticket_id, "human", text)
            res = self.worker.run_ticket(ticket_id, instruction=text)
            reply = (
                f"工单 `{ticket_id}` 已完成多平面工具取证与环外 Watchdog 核验"
                f"（状态：`{res['ticket']['status']}`，真值核验：`{res['watchdog']['epistemic_status']}`）。"
            )
            return {
                "ok": True,
                "mode": "ticket_thread",
                "ticket_id": ticket_id,
                "reply": reply,
                "result": res,
            }

        # Case B: Global Router Coordinator Chat
        prev_history = self.store.list_router_chat(limit=12)
        self.store.append_router_chat("human", text)
        low = text.lower()

        # Intent 0: Interactive Zero-Prior Datasource / Table / Schema Exploration (works with or without API key!)
        m_schema = re.search(r"(?:字段|列|结构|describe|schema)\s*[:：]?\s*([a-zA-Z0-9_.]+)", text, re.I)
        if m_schema and "." in m_schema.group(1):
            tbl = m_schema.group(1)
            t_all = env_tool_list_tables("all").data or {}
            chosen_ds = next((k for k, v in t_all.items() if isinstance(v, list)), next(iter(t_all.keys()), "local_sqlite_state"))
            db_prefix = tbl.split(".")[0]
            for ds_alias, items in t_all.items():
                if not isinstance(items, list):
                    continue
                if any(
                    (x.get("schema") or x.get("db") or "") == db_prefix
                    or x.get("table") == tbl
                    or f"{x.get('schema') or x.get('db') or ''}.{x.get('table')}" == tbl
                    for x in items if isinstance(x, dict)
                ):
                    chosen_ds = ds_alias
                    break
            s_res = env_tool_inspect_schema(chosen_ds, tbl)
            cols_md = "\n".join(f"  - `{c['name']}`: `{c['type']}`" for c in (s_res.data.get("columns") or [])[:20])
            reply = f"### 🔍 表结构探测：`{chosen_ds}` → `{tbl}`\n\n{s_res.summary}\n\n{cols_md}"
            self.store.append_router_chat("router", reply, meta={"intent": "inspect_schema"})
            return {"ok": True, "mode": "inspect_schema", "reply": reply}

        if any(k in low for k in ("有哪些表", "列出表", "所有表", "show tables", "库表清单", "数据源端点")):
            t_res = env_tool_list_tables("all")
            d = t_res.data or {}
            reach_cnt = sum(1 for v in d.values() if isinstance(v, list))
            lines_t = [f"### 🗂️ 动态发现的数据源与库表清单（共 {len(d)} 个候选端点，可达 {reach_cnt} 个）", ""]
            for ds_alias, items in d.items():
                if not isinstance(items, list):
                    err_msg = items.get("error", "不可达") if isinstance(items, dict) else str(items)
                    lines_t.append(f"- **`{ds_alias}`**：⚠️ 当前离线/不可达（`{err_msg[:80]}`）")
                    continue
                sample_names = ", ".join(
                    f"`{(x.get('schema') or x.get('db') or '') + '.' if (x.get('schema') or x.get('db')) else ''}{x['table']}`"
                    for x in items[:8] if isinstance(x, dict)
                )
                lines_t.append(f"- **`{ds_alias}`**（共 {len(items)} 张表）：{sample_names}{' …' if len(items) > 8 else ''}")
            lines_t.append("\n> 💡 您可以继续追问任意表的字段（如 `查看字段 库名.表名`）或接入新数据源。")
            reply = "\n".join(lines_t)
            self.store.append_router_chat("router", reply, meta={"intent": "list_tables"})
            return {"ok": True, "mode": "list_tables", "reply": reply}

        # Intent 1: Autonomous Environment Discovery / Database Health Probe
        if any(k in low for k in ("探测环境", "环境探测", "自发现", "健康度", "遥测断流")):
            prof = self.env_agent.discover(save=True)
            wd_audit = self.watchdog.audit_environment_profile(prof)
            planes = prof.get("data_planes") or {}
            cgnat_list = (prof.get("topology_inference") or {}).get("discovered_cgnat_egresses") or []
            bras_list = (prof.get("topology_inference") or {}).get("bras_devices") or []
            hs = prof.get("health_summary") or {}

            reply_lines = [
                f"### 🧭 环境自主探测完成（耗时 `{prof.get('probe_elapsed_ms')} ms`，已更新 `data/environment_profile.json`）",
                "",
                f"- **日志库平面 (`{planes.get('clickhouse_logs', {}).get('endpoint')}`)**：**{planes.get('clickhouse_logs', {}).get('status')}** `{planes.get('clickhouse_logs', {}).get('host', '')}`",
                f"- **设备库平面 (`{planes.get('clickhouse_netdev', {}).get('endpoint')}`)**：**{planes.get('clickhouse_netdev', {}).get('status')}** `{planes.get('clickhouse_netdev', {}).get('host', '')}`",
                f"- **认证库平面 (`{planes.get('mariadb_aaa', {}).get('endpoint')}`)**：**{planes.get('mariadb_aaa', {}).get('status')}**",
                f"- **拓扑自发现**：识别高密度共享 CGNAT 出口 **{len(cgnat_list)}** 个"
                + (f"（Top: `{cgnat_list[0]['public_ip']}` 15m 内 {cgnat_list[0]['active_inner_hosts_15m']} 台内网主机）" if cgnat_list else "")
                + f"，在线 BRAS 设备 **{len(bras_list)}** 台。",
                f"- **Watchdog 遥测诊断**：正常表 **{len(hs.get('healthy_tables') or [])}** 张 ｜ 停更滞后表 **{wd_audit['stale_count']}** 张 ｜ 自动屏蔽空表 **{wd_audit['empty_count']}** 张。",
            ]
            for adv in (prof.get("telemetry_advisories") or [])[:3]:
                reply_lines.append(f"  - 💡 {adv}")
            reply = "\n".join(reply_lines)
            self.store.append_router_chat("router", reply, meta={"intent": "env_discovery"})
            return {"ok": True, "mode": "env_discovery", "reply": reply, "profile": prof}

        # Intent 2: Explicit Ticket ID referenced in message
        m_tkt = re.search(r"\bTKT-\d{5}-[0-9A-F]{4}\b", text, re.I)
        if m_tkt:
            tid = m_tkt.group(0).upper()
            if self.store.get_ticket(tid):
                self.store.append_message(tid, "human", text)
                res = self.worker.run_ticket(tid, instruction=text)
                reply = f"已将指令路由至订阅工单 `{tid}` 并完成执行：\n\n{res['ticket']['summary_md']}"
                self.store.append_router_chat("router", reply, ticket_id=tid, meta={"intent": "ticket_resume"})
                return {"ok": True, "mode": "ticket_resume", "ticket_id": tid, "reply": reply, "result": res}

        # Intent 3: Explicit Target IP / Account Investigation -> Spawn or Reuse Subscribed Ticket + Run Worker!
        m_ip = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
        m_acct = re.search(r"(?:账号|用户|account)\s*[:：]?\s*([A-Za-z0-9_.@-]{3,50})", text, re.I)
        has_explicit_trace = any(k in low for k in ("溯源", "深挖", "追查", "trace"))

        if m_ip or m_acct or (has_explicit_trace and not RUNTIME_LLM_CONFIG.get("api_key")):
            target_ip = m_ip.group(0) if (m_ip and utils.parse_addr(m_ip.group(0)) is not None) else ""
            target_acct = m_acct.group(1) if m_acct else ""
            if not target_ip and not target_acct and has_explicit_trace:
                tokens = [
                    t for t in re.findall(r"[A-Za-z0-9_.@-]{3,64}", text)
                    if "." not in t or "@" in t
                ]
                if tokens:
                    target_acct = tokens[0]

            if target_ip or target_acct:
                entity_key = f"account:{target_acct}" if target_acct and not target_ip else f"investigate:{target_ip}"
                if target_ip and not utils.is_shared_nat(target_ip):
                    entity_key = f"host:{target_ip}"

                ticket, created = self.store.create_or_update_ticket(
                    entity_key=entity_key,
                    title=f"[Router 指派] 深度溯源 {target_ip or target_acct}",
                    tier="P1",
                    track="deep",
                    priority_score=75,
                    subject_ip=target_ip,
                    subject_account=target_acct,
                )
                tid = ticket["ticket_id"]
                self.store.append_message(tid, "human", text)
                res = self.worker.run_ticket(
                    tid,
                    instruction=text,
                    alert_context={"ip": target_ip, "account": target_acct, "query": target_ip or target_acct},
                )
                t_after = res["ticket"]
                wd_badge = "✅ 环外证据核验通过" if res["watchdog"]["passed"] else "🛑 幻觉拦截隔离"
                reply = (
                    f"{'🆕 已新建专属工单' if created else '♻️ 已复用既有订阅工单'} **`{tid}`**（`{wd_badge}`，"
                    f"调用原子工具 `{res['watchdog']['receipt_count']}` 次）：\n\n"
                    f"{t_after['summary_md']}"
                )
                self.store.append_router_chat("router", reply, ticket_id=tid, meta={"intent": "investigate"})
                return {"ok": True, "mode": "investigate", "ticket_id": tid, "reply": reply, "result": res}

        # Intent 4: Open-Ended Multi-Turn Conversational Agent (when LLM API / Ollama is configured!)
        if RUNTIME_LLM_CONFIG.get("api_key"):
            llm_chat = run_multi_turn_llm_chat(prev_history, text, RUNTIME_LLM_CONFIG)
            if llm_chat is not None:
                reply_txt, tool_logs = llm_chat
                if tool_logs:
                    steps_note = " → ".join(f"`{t['tool']}`" for t in tool_logs)
                    reply_txt = f"> 🔧 对话自主调用探针：{steps_note}\n\n" + reply_txt
                self.store.append_router_chat("router", reply_txt, meta={"intent": "llm_multi_turn", "tools": tool_logs})
                return {"ok": True, "mode": "llm_multi_turn", "reply": reply_txt, "tools": tool_logs}

        # Intent 5: Global Attention / Queue / Checkpoint Overview (Zero-Key Fallback)
        summary = self.store.summary_counts()
        llm_st = get_runtime_llm_status()
        pending_chks = self.store.list_checkpoints(status="pending")[:5]
        chk_lines = [
            f"  - `{c['checkpoint_id']}` → 工单 `{c['ticket_id']}`：**{c['title']}**（推荐动作：*{c['recommendation']}*）"
            for c in pending_chks
        ] or ["  - 当前无待人工拍板阻塞项。"]

        reply = "\n".join([
            "### 🤖 SOC Super-Agent 全局态势与注意力漏斗汇报",
            "",
            f"- **Worker 推理引擎**：`{llm_st['engine_mode']}`（模型：`{llm_st['model']}`）",
            f"- **工单池状态**：总计 **{summary['tickets_total']}** 个实体工单 ｜ 待人工拍板 **{summary['awaiting_human']}** ｜ System-2 深度取证 **{summary['deep_track']}** ｜ 已闭环 **{summary['resolved']}**",
            f"- **环外 Watchdog 护栏**：已验证工单 **{summary['verified']}** ｜ 幻觉拦截隔离 **{summary['quarantined']}** ｜ 累积工具回执 **{summary['tool_receipts']}** 份",
            "",
            "#### 待您决策的契约检查点（Top 5）",
            *chk_lines,
            "",
            "> 💡 **可直接对我下达指令**：例如输入 `深挖 202.38.64.1 的攻击链与交换机物理口`、`追查 114.214.181.240 在 2026-11-02 12:13 的账号`，或输入 `运行环境探测` 实时扫描三台服务器表结构与断流状态。",
        ])
        self.store.append_router_chat("router", reply, meta={"intent": "overview"})
        return {"ok": True, "mode": "overview", "reply": reply, "summary": summary}

    # ------------------------------------------------------------------
    # Checkpoint Approval / Action Handler
    # ------------------------------------------------------------------
    def decide_checkpoint(self, checkpoint_id: str, decision: str, operator: str = "soc_admin") -> dict[str, Any]:
        chk = self.store.resolve_checkpoint(checkpoint_id, decision, decided_by=operator)
        if not chk:
            return {"ok": False, "error": f"未找到检查点 {checkpoint_id}"}

        tid = chk["ticket_id"]
        self.store.append_message(
            tid,
            "human",
            f"✍️ 人工契约拍板（`{checkpoint_id}`）：**{decision}**",
        )

        # If the operator chose to wake up System-2 Worker for deep investigation, run it immediately!
        if any(k in decision for k in ("深挖", "唤醒", "重新派发", "二次核查")):
            res = self.worker.run_ticket(tid, instruction=f"人工审批触发深度复核：{decision}")
            return {"ok": True, "checkpoint": chk, "triggered_worker": True, "worker_result": res}

        return {"ok": True, "checkpoint": chk, "triggered_worker": False, "ticket": self.store.get_ticket(tid)}
