"""按"出口 + 端口 + 目的 + 时刻"逐条重算被认领的事件（命令行入口）。

逻辑在 `claim_audit.py`，这个文件只负责解析参数、把结果打到终端。

    python tests/verify_claims_strict.py                       # 核全部
    python tests/verify_claims_strict.py --limit 400           # 抽查
    python tests/verify_claims_strict.py --since "2026-11-07 21:00:00"
    python tests/verify_claims_strict.py --reset-bad           # 不成立的退回队列
    python tests/verify_claims_strict.py --db state_strict.db --report-dir behavior_report_strict
"""
from __future__ import annotations

import os as _os
import sys as _sys

_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))

import argparse

import claim_audit
import config


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="时刻级复核被认领的事件")
    p.add_argument("--db", default=None, help=f"状态库，默认 {config.STATE_DB}")
    p.add_argument("--report-dir", default="",
                   help="只核这个目录下报告产生的认领（隔离实验时用）")
    p.add_argument("--evidence", metavar="文件.md", default="",
                   help="把逐条证据写成 Markdown")
    p.add_argument("--reset-bad", action="store_true",
                   help="不成立的认领退回待处理队列")
    p.add_argument("--since", default="", help="只核这个时刻之后处理的认领")
    p.add_argument("--limit", type=int, default=0, help="最多核多少条（0 = 全部）")
    p.add_argument("--workers", type=int, default=0, help="并发数")
    args = p.parse_args(argv)

    stats = claim_audit.audit_claims(
        db_path=args.db or str(config.STATE_DB),
        report_dir=args.report_dir or None,
        evidence=args.evidence or None,
        reset_bad=args.reset_bad,
        since=args.since or None,
        limit=args.limit,
        workers=args.workers or None,
    )
    return 0 if stats["bad"] == 0 else 1


if __name__ == "__main__":
    _sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())