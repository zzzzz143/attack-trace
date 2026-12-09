# -*- coding: utf-8 -*-
"""Out-of-Loop Supervision Layer (`OutOfLoopWatchdog`).

Implements DeepSeek Super-agent's external Watchdog principle—running completely outside
the Worker's reasoning loop so it cannot be subverted by stalled queries or LLM hallucinations:
  1. Runtime Lease Watchdog: Detects hung/expired `running` Worker sessions and recovers them.
  2. Telemetry Health Watchdog: Monitors data-plane freshness (e.g. `wlt_maps` staleness,
     empty WAF tables) and logs autonomous failover advisories.
  3. Epistemic Zero-Hallucination Watchdog: Audits every Worker conclusion against deterministic
     `sa_tool_receipts` (`proved_ips`, `proved_accounts`, `proved_macs`). Any ungrounded identity
     assertion is immediately quarantined (`epistemic_status = 'quarantined'`), enforcing
     Fail-Closed attribution ("宁可未归属，绝不指错人").
"""

from __future__ import annotations

import re
import time
from typing import Any

import claim_audit
import config
from super_agent.store import SuperAgentStore

# Matches explicit attribution assertions in Worker Markdown output (requiring an explicit colon `:` / `：`, e.g. `- **归属账号**：`alice`` or `归属账号: bob`)
_CLAIMED_ACCT_RE = re.compile(
    r"(?:归属账号|锁定账号|确认账号|持有人账号|实名账号|关联账号|登录账号|归属用户)[*_`\s]{0,4}[：:][*_`\s]{0,4}`?([A-Za-z0-9_.@\\-]{2,64})`?"
)
_CLAIMED_MAC_RE = re.compile(
    r"(?:终端\s*MAC|设备\s*MAC|锁定\s*MAC|物理地址|\bMAC\s*地址)[*_`\s]{0,4}[：:][*_`\s]{0,4}`?((?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}|(?:[0-9a-fA-F]{4}[.-]){2}[0-9a-fA-F]{4}|[0-9a-fA-F]{12})`?",
    re.I,
)
_NEGATED_CLAIM_TOKENS = frozenset({"", "NONE", "NULL", "UNKNOWN", "N/A", "NA", "-", "未归属", "未找到", "未知", "无", "待定", "存疑"})


def _norm_mac(m: str) -> str:
    s = re.sub(r"[^0-9a-fA-F]", "", str(m or "")).lower()
    return s if len(s) == 12 else str(m or "").lower()


class OutOfLoopWatchdog:
    """External supervisor decoupled from Worker reasoning context."""

    def __init__(self, store: SuperAgentStore):
        self.store = store

    # ------------------------------------------------------------------
    # 1. Runtime Lease Recovery
    # ------------------------------------------------------------------
    def scan_stalled_tickets(self, now_ts: float | None = None) -> list[str]:
        now = now_ts if now_ts is not None else time.time()
        running = self.store.list_tickets(status="running", limit=100)
        recovered: list[str] = []
        for t in running:
            lease = float(t.get("worker_lease_until") or 0)
            if lease > 0 and lease < now:
                tid = t["ticket_id"]
                self.store.update_ticket_fields(
                    tid,
                    status="awaiting_human",
                    worker_lease_until=0,
                )
                self.store.append_message(
                    tid,
                    "watchdog",
                    "⚠️ 环外 Watchdog 检测到 Worker 执行租约超时，已自动中断挂起会话并转入人工检查点。",
                )
                self.store.create_checkpoint(
                    ticket_id=tid,
                    gate_type="candidate_arbitration",
                    title=f"Worker 租约超时恢复：{t['entity_key']}",
                    options=["重新派发 Worker 深挖", "转人工线下核查", "忽略并关闭工单"],
                    recommendation="重新派发 Worker 深挖",
                )
                self.store.log_watchdog(
                    "lease_recovery",
                    "WARNING",
                    f"工单 {tid} ({t['entity_key']}) 超过租约时限，已自动回收并创建人工检查点。",
                    target_id=tid,
                )
                recovered.append(tid)
        return recovered

    # ------------------------------------------------------------------
    # 2. Telemetry Health & Drift Supervision
    # ------------------------------------------------------------------
    def audit_environment_profile(self, profile: dict[str, Any]) -> dict[str, Any]:
        hs = profile.get("health_summary") or {}
        stale = hs.get("stale_tables") or []
        empty = hs.get("disabled_empty_tables") or []
        planes = profile.get("data_planes") or {}

        offline_planes = [
            name for name, info in planes.items()
            if isinstance(info, dict) and info.get("status") == "OFFLINE"
        ]
        for p in offline_planes:
            self.store.log_watchdog(
                "telemetry_stale",
                "CRITICAL",
                f"数据平面 `{p}` 当前离线不可达，相关取证工具将返回 Unknown（不作否定推断）。",
                target_id=p,
            )
        for st in stale:
            self.store.log_watchdog(
                "telemetry_stale",
                "WARNING",
                f"遥测数据源停更预警：{st}；已通知 Worker 优先路由至 BRAS 会话快照与无线实时流。",
                target_id=st.split()[0],
            )
        if empty:
            self.store.log_watchdog(
                "telemetry_stale",
                "INFO",
                f"自动屏蔽 {len(empty)} 张无数据空表（{', '.join(empty[:4])}），防止无效查询与空章节污染。",
                target_id="schema_pruning",
            )
        return {
            "offline_planes": offline_planes,
            "stale_count": len(stale),
            "empty_count": len(empty),
        }

    # ------------------------------------------------------------------
    # 3. Epistemic Guardrail (Zero-Hallucination Receipt Verification)
    # ------------------------------------------------------------------
    def verify_worker_conclusion(
        self,
        ticket_id: str,
        conclusion_md: str,
        claimed_account: str = "",
        claimed_mac: str = "",
    ) -> dict[str, Any]:
        """Verify that every identity claimed by the Worker is backed by deterministic tool receipts."""
        receipts = self.store.get_tool_receipts(ticket_id)
        proved_accounts = {a for r in receipts for a in (r.get("proved_accounts") or []) if a}
        proved_macs = {_norm_mac(m) for r in receipts for m in (r.get("proved_macs") or []) if m}
        proved_ips = {ip for r in receipts for ip in (r.get("proved_ips") or []) if ip}

        # Extract accounts/MACs explicitly asserted in Markdown text + structured fields
        asserted_accounts = {
            a for a in _CLAIMED_ACCT_RE.findall(conclusion_md or "")
            if a.strip().upper() not in _NEGATED_CLAIM_TOKENS
        }
        if claimed_account and claimed_account.strip().upper() not in _NEGATED_CLAIM_TOKENS:
            asserted_accounts.add(claimed_account.strip())

        asserted_macs = {
            _norm_mac(m) for m in _CLAIMED_MAC_RE.findall(conclusion_md or "")
            if m.strip().upper() not in _NEGATED_CLAIM_TOKENS
        }
        if claimed_mac and claimed_mac.strip().upper() not in _NEGATED_CLAIM_TOKENS:
            asserted_macs.add(_norm_mac(claimed_mac))

        ungrounded_accounts = sorted(a for a in asserted_accounts if a not in proved_accounts)
        ungrounded_macs = sorted(m for m in asserted_macs if m and m not in proved_macs)

        if ungrounded_accounts or ungrounded_macs:
            detail = (
                f"拦截未受底层回执支撑的归因断言！"
                f"无证据账号={ungrounded_accounts}，无证据MAC={ungrounded_macs} "
                f"（已证实集合：accounts={sorted(proved_accounts)}, macs={sorted(proved_macs)}）"
            )
            self.store.update_ticket_fields(
                ticket_id,
                epistemic_status="quarantined",
                status="quarantined",
            )
            self.store.append_message(
                ticket_id,
                "watchdog",
                f"🛑 **环外零幻觉护栏拦截（QUARANTINED）**：{detail}\n"
                "根据「宁可未归属，绝不指错人」原则，该未经工具证据回执证实的归因结论已被隔离作废。",
            )
            self.store.log_watchdog("epistemic_quarantine", "CRITICAL", detail, target_id=ticket_id)
            return {
                "passed": False,
                "epistemic_status": "quarantined",
                "ungrounded_accounts": ungrounded_accounts,
                "ungrounded_macs": ungrounded_macs,
                "receipt_count": len(receipts),
            }

        self.store.update_ticket_fields(ticket_id, epistemic_status="verified")
        seal_msg = (
            f"✅ **环外 Watchdog 证据一致性核验通过（VERIFIED）**："
            f"共核对 {len(receipts)} 份原子工具回执"
            f"（证实 IP {len(proved_ips)} 个、实名账号 {len(proved_accounts)} 个、终端 MAC {len(proved_macs)} 个），"
            "零幻觉越界断言。"
        )
        self.store.append_message(ticket_id, "watchdog", seal_msg)
        self.store.log_watchdog(
            "epistemic_pass",
            "INFO",
            f"工单 {ticket_id} 通过证据回执核验（回执={len(receipts)}，账号={sorted(proved_accounts)[:3]}）。",
            target_id=ticket_id,
        )
        return {
            "passed": True,
            "epistemic_status": "verified",
            "proved_accounts": sorted(proved_accounts),
            "proved_macs": sorted(proved_macs),
            "proved_ips": sorted(proved_ips),
            "receipt_count": len(receipts),
        }

    # ------------------------------------------------------------------
    # 4. Claim Audit Invariant Check Bridge
    # ------------------------------------------------------------------
    def run_claim_audit_check(self) -> dict[str, Any]:
        try:
            res = claim_audit.audit_db(str(config.STATE_DB), str(config.REPORT_DIR), fix=False)
            bad = int(res.get("uncovered", 0))
            self.store.log_watchdog(
                "epistemic_pass" if bad == 0 else "epistemic_quarantine",
                "INFO" if bad == 0 else "WARNING",
                f"全库事件归并反事实核验完成：检查 {res.get('checked', 0)} 条关联事件，未覆盖误差 {bad} 条。",
                target_id="state.db",
            )
            return res
        except Exception as exc:  # noqa: BLE001
            return {"error": str(exc)}
