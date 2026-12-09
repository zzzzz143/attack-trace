# -*- coding: utf-8 -*-
"""离线自测：验证 SOC Super-Agent 五大架构不变量（无需外网/数据库隧道即可独立通过）。

测试项：
  1. 实体订阅复用（Ticket Thread Subscription）：同一实体重复触发不分裂新工单，自动累加进同一会话；
  2. 环外零幻觉看门狗（Epistemic Watchdog）：
     - 有工具证据回执支撑的账号/MAC 断言 → `epistemic_status == 'verified'`；
     - 模型脑补未出现在任何工具回执中的账号（如 `fake_hallucinated_user`） → 立即拦截并标记 `quarantined`！
  3. 环外租约超时自愈（Runtime Lease Watchdog）：挂起超时的 running 工单被自动回收并生成人工检查点；
  4. 面向注意力的契约拍板（Human-in-the-Loop Checkpoints）：审批后状态流转闭环；
  5. Router 协调与隔离 Worker 多跳工具链：对真实历史库中的 `202.38.64.1` 执行完整溯源与攻击链关联。
"""

from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, str(ROOT))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from super_agent.router import SuperAgentRouter  # noqa: E402
from super_agent.store import SuperAgentStore  # noqa: E402
from super_agent.watchdog import OutOfLoopWatchdog  # noqa: E402


def main() -> int:
    ok = True

    def check(cond: bool, msg: str) -> None:
        nonlocal ok
        print(("  [√] " if cond else "  [×] ") + msg)
        ok = ok and bool(cond)

    with tempfile.TemporaryDirectory() as tmp:
        db_file = Path(tmp) / "test_sa.db"
        prof_file = Path(tmp) / "test_env_profile.json"
        store = SuperAgentStore(db_file)
        watchdog = OutOfLoopWatchdog(store)
        router = SuperAgentRouter(store=store, profile_path=prof_file)

        print("一、实体订阅工单复用（防止注意力碎片化）")
        t1, c1 = store.create_or_update_ticket(
            entity_key="account:alice_ustc",
            title="首次外联告警",
            tier="P2",
            priority_score=50,
            event_delta=2,
        )
        t2, c2 = store.create_or_update_ticket(
            entity_key="account:alice_ustc",
            title="后续高危回连告警",
            tier="P0",
            priority_score=92,
            event_delta=3,
        )
        check(c1 is True and c2 is False, "同一实体二次告警不分裂新工单")
        check(t1["ticket_id"] == t2["ticket_id"], "复用同一 ticket_id 保持会话连续")
        check(t2["tier"] == "P0" and t2["event_count"] == 5, "工单自动提权至 P0 并累加事件计数")

        print("\n二、环外零幻觉证据看门狗（Epistemic Guardrail）")
        store.record_tool_receipt(
            ticket_id=t1["ticket_id"],
            tool_name="trace_nat_session",
            args={"ip": "210.45.118.14", "port": 59373},
            proved_ips=["210.45.118.14", "100.65.29.125"],
            proved_accounts=["alice_ustc"],
            proved_macs=["7ed7749555e8"],
            raw_summary="五元组命中 alice_ustc",
        )
        v_ok = watchdog.verify_worker_conclusion(
            t1["ticket_id"],
            "综合核查结论：\n- 归属账号：`alice_ustc`\n- 终端 MAC：`7e:d7:74:95:55:e8`",
            claimed_account="alice_ustc",
        )
        check(v_ok["passed"] is True and v_ok["epistemic_status"] == "verified",
              "有底层回执支撑的实名账号与 MAC（含冒号格式归一化）通过核验")

        # Simulate an LLM hallucinating an ungrounded student ID!
        t_hal, _ = store.create_or_update_ticket(
            entity_key="nat_slot:218.22.21.19:44112",
            title="测试模型幻觉拦截",
            tier="P1",
        )
        store.record_tool_receipt(
            ticket_id=t_hal["ticket_id"],
            tool_name="trace_nat_session",
            args={"ip": "218.22.21.19", "port": 44112},
            proved_ips=["218.22.21.19"],
            proved_accounts=[],
            raw_summary="多个候选冲突，未命中唯一账号",
        )
        v_bad = watchdog.verify_worker_conclusion(
            t_hal["ticket_id"],
            "根据上下文推测，本次攻击的归属账号：`hallucinated_bob_2026`。",
        )
        check(v_bad["passed"] is False and v_bad["epistemic_status"] == "quarantined",
              "无工具回执支撑的脑补账号断言被环外 Watchdog 当场拦截并标记 quarantined")
        check("hallucinated_bob_2026" in v_bad["ungrounded_accounts"],
              f"准确揪出越界脑补账号: {v_bad['ungrounded_accounts']}")

        print("\n三、环外运行看门狗（Worker 租约超时自动回收）")
        t_hung, _ = store.create_or_update_ticket(
            entity_key="host:202.38.88.99",
            title="模拟慢查询卡死工单",
            status="running",
        )
        store.update_ticket_fields(t_hung["ticket_id"], status="running", worker_lease_until=time.time() - 10)
        rec = watchdog.scan_stalled_tickets()
        after_hung = store.get_ticket(t_hung["ticket_id"])
        check(t_hung["ticket_id"] in rec and after_hung["status"] == "awaiting_human",
              "超时挂起的 running 工单被环外 Watchdog 自动捞回并转人工检查点")

        print("\n四、Router 自然语言指派 + 隔离 Worker 工具链 + 契约拍板")
        # Mock network-touching tools only if tunnels are offline; local DB/report tools work offline!
        import super_agent.tools as sa_tools
        orig_l2 = sa_tools.TOOL_DISPATCH["trace_l2_switch_port"]
        orig_dns = sa_tools.TOOL_DISPATCH["probe_dns_footprint"]
        sa_tools.TOOL_DISPATCH["trace_l2_switch_port"] = lambda ip, alert_time="": sa_tools.ToolExecutionResult(
            "trace_l2_switch_port", True, f"模拟二层定位 {ip} -> MAC aabbccddeeff",
            data={"ip": ip, "mac": "aabbccddeeff", "location": "理化大楼汇聚交换机 Gi1/0/12"},
            proved_ips=[ip], proved_macs=["aabbccddeeff"], elapsed_ms=3.2,
        )
        sa_tools.TOOL_DISPATCH["probe_dns_footprint"] = lambda ip_or_domain, alert_time="": sa_tools.ToolExecutionResult(
            "probe_dns_footprint", True, "无特殊域名", data={"records": []}, proved_ips=[ip_or_domain], elapsed_ms=1.5,
        )
        try:
            res = router.handle_human_message("深挖 202.38.95.110 的攻击链与物理端口")
            check(res["ok"] is True and res["mode"] == "investigate", "Router 正确识别调查意图并派发隔离 Worker")
            tid_real = res["ticket_id"]
            t_real = store.get_ticket(tid_real)
            receipts = store.get_tool_receipts(tid_real)
            check(len(receipts) >= 3, f"Worker 自动串联调用 {len(receipts)} 个原子工具并写入回执账本")
            check(t_real["epistemic_status"] == "verified", "Worker 研判结论通过环外 Watchdog 真值核验")

            pending_chks = [c for c in store.list_checkpoints(status="pending") if c["ticket_id"] == tid_real]
            check(len(pending_chks) == 1, "高危工单自动生成待人工拍板契约检查点")
            dec = router.decide_checkpoint(pending_chks[0]["checkpoint_id"], "批准隔离终端并下发边界阻断工单")
            check(dec["ok"] is True and dec["ticket"]["status"] == "resolved", "人工契约拍板后工单自动流转至 resolved 闭环")
        finally:
            sa_tools.TOOL_DISPATCH["trace_l2_switch_port"] = orig_l2
            sa_tools.TOOL_DISPATCH["probe_dns_footprint"] = orig_dns

        print("\n五、百分制四维校准评分与 MCP 协议安全护栏")
        import attack_chain
        import mcp_server

        c_loop = {"chain_id": "CH-1", "archetype": "compromise_closed_loop", "archetype_label": "失陷闭环", "chain_bonus": 420}
        ev_p0 = {
            "kind": "outbound", "confidence": "exact", "category": "intrusion",
            "alerts_detail": [{"attack": "SilverFox_RAT_Dushu_Connection", "severity": "HIGH", "action": "Permit & Logging"}],
            "alert_total": 15, "total_out_bytes": 50 * 1024 * 1024,
        }
        ev_exhausted = {
            "kind": "exhausted", "confidence": "none", "category": "intrusion", "is_nat_carrier": True,
            "raw_alerts": [{"attack": "SilverFox_RAT_Dushu_Connection", "severity": "HIGH", "action": "Permit & Logging"}],
            "event_count": 1,
        }
        ev_blocked = {
            "kind": "inbound", "confidence": "none", "category": "intrusion",
            "raw_alerts": [{"attack": "ThinkPHP_5_Remote_Code_Execution_Vulnerability", "severity": "HIGH", "action": "Drop & Logging"}],
            "attack_rows": 2,
        }
        rk_p0 = attack_chain.rank_report(ev_p0, c_loop)
        rk_sec = attack_chain.rank_report(ev_p0, c_loop, is_secondary_for_entity=True)
        rk_exh = attack_chain.rank_report(ev_exhausted)
        rk_blk = attack_chain.rank_report(ev_blocked)

        check(rk_p0["priority_tier"].startswith("P0") and 75.0 <= rk_p0["priority_score"] <= 100.0,
              f"实名失陷闭环精准命中 P0（得分={rk_p0['priority_score']}）")
        check(not rk_sec["priority_tier"].startswith("P0") and rk_sec["priority_score"] < rk_p0["priority_score"],
              f"同实体次要重复报告自动折叠降权（{rk_p0['priority_score']} -> {rk_sec['priority_score']}）")
        check(not rk_exh["priority_tier"].startswith("P0") and rk_exh["priority_score"] < 40.0,
              f"数据源穷尽无法追查的共享出口孤立告警被挤出 P0/P1（得分={rk_exh['priority_score']}）")
        check(rk_blk["priority_score"] < 35.0,
              f"被边界全量 Drop 拦截的扫描自动衰减降权（得分={rk_blk['priority_score']}）")
        check(mcp_server.run_selftest() == 0, "MCP JSON-RPC 2.0 协议握手、13 工具暴露与只读 SQL 护栏自测通过")

    print("\n" + ("Super-Agent 自测全部通过" if ok else "Super-Agent 自测存在失败项"))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
