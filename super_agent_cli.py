# -*- coding: utf-8 -*-
"""CLI Entrypoint for the CGNAT-Aware SOC Super-Agent Runtime (`super_agent_cli.py`).

Usage examples:
    python super_agent_cli.py --discover                  # Run autonomous DB schema & CGNAT entropy discovery
    python super_agent_cli.py --bootstrap                 # Seed high-value P0 & Handoff tickets from workspace
    python super_agent_cli.py --ask "深挖 202.38.64.1"     # Send natural-language command to Super-Agent Router
    python super_agent_cli.py --watchdog                  # Run Out-of-Loop Watchdog lease + claim_audit check
"""

from __future__ import annotations

import argparse
import json
import sys

from super_agent.router import SuperAgentRouter


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CGNAT-Aware SOC Super-Agent Runtime CLI")
    parser.add_argument("--discover", action="store_true", help="运行环境自主探测子智能体，生成 data/environment_profile.json")
    parser.add_argument("--bootstrap", action="store_true", help="从现有状态库与报告库提炼高危工单与人工检查点")
    parser.add_argument("--ingest", type=int, default=0, metavar="N", help="按两级漏斗接入 N 条待处理告警事件")
    parser.add_argument("--ask", type=str, default="", help="向 Router 发送单轮自然语言溯源/运维指令")
    parser.add_argument("--chat", action="store_true", help="进入交互式多轮对话模式（支持环境探索、表结构问答与溯源派单）")
    parser.add_argument("--ticket", type=str, default="", help="指定工单线程 ID (如 TKT-xxxxx-xxxx) 追加对话")
    parser.add_argument("--watchdog", action="store_true", help="执行环外 Watchdog 租约扫描与全库归并反事实审计")
    args = parser.parse_args(argv)

    router = SuperAgentRouter()

    if args.discover:
        prof = router.env_agent.discover(save=True)
        router.watchdog.audit_environment_profile(prof)
        print(json.dumps({
            "mode": prof["mode"],
            "elapsed_ms": prof["probe_elapsed_ms"],
            "data_planes": {k: v.get("status") for k, v in prof["data_planes"].items()},
            "discovered_cgnat_count": len(prof["topology_inference"]["discovered_cgnat_egresses"]),
            "bras_devices": len(prof["topology_inference"]["bras_devices"]),
            "health_summary": prof["health_summary"],
            "advisories": prof["telemetry_advisories"],
        }, ensure_ascii=False, indent=2))
        return 0

    if args.bootstrap:
        res = router.bootstrap_if_empty()
        print(f"[√] Super-Agent 工单池初始化完成: {res}")
        return 0

    if args.ingest > 0:
        res = router.ingest_pending_events(limit=args.ingest)
        print(f"[√] 事件流两级过滤接入完成: {res}")
        return 0

    if args.watchdog:
        stalled = router.watchdog.scan_stalled_tickets()
        audit = router.watchdog.run_claim_audit_check()
        print(json.dumps({"recovered_leases": stalled, "claim_audit": audit}, ensure_ascii=False, indent=2))
        return 0

    if args.chat:
        router.bootstrap_if_empty()
        print("=== 🤖 CGNAT 攻击溯源与环境自发现对话智能体 (输入 exit 退出) ===")
        while True:
            try:
                q = input("\n🧑‍💻 You > ").strip()
            except (EOFError, KeyboardInterrupt):
                print("\nBye.")
                break
            if not q:
                continue
            if q.lower() in ("exit", "quit", "q"):
                break
            out = router.handle_human_message(q, ticket_id=args.ticket)
            print("\n🤖 Agent >\n" + out["reply"])
        return 0

    if args.ask:
        router.bootstrap_if_empty()
        out = router.handle_human_message(args.ask, ticket_id=args.ticket)
        print(out["reply"])
        return 0

    router.bootstrap_if_empty()
    out = router.handle_human_message("全局状态总览")
    print(out["reply"])
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())
