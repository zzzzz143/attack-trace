"""按现行网段规则重算事件方向，并清理因此失效的报告。

背景：`daily_events.direction` 是入库那一刻算好的，之后就固定了。
网段表改过以后，老行还留着旧方向——实测有 2,323 条"入向"事件，
其目的地址根本不在校内（`210.45.224/234/238/239.0/24`），
在认证库、有线台账、无线日志里都是 0 条记录，属于校外地址。

这些事件不该出"校内资产被攻击"的报告，必须把报告撤掉、事件标为跳过。

用法：
    python fix_direction.py --dry-run     # 只看会改多少
    python fix_direction.py               # 真的改
"""
from __future__ import annotations

import argparse
import shutil
import sqlite3
import sys
from pathlib import Path

import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
import utils

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

BAK = Path("_wrong_direction_20261106")


def archive(report_path: str | None) -> int:
    if not report_path:
        return 0
    md = Path(report_path)
    n = 0
    BAK.mkdir(exist_ok=True)
    for f in (md, Path(str(md) + ".json"), md.with_suffix(".png"), md.with_suffix(".mmd")):
        if f.exists():
            shutil.move(str(f), str(BAK / f.name))
            n += 1
    return n


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="重算事件方向并清理失效报告")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)

    conn = sqlite3.connect("state.db")
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT fingerprint, src_ip, dst_ip, direction, category, state, analysis_kind, report_path "
        "FROM daily_events"
    ).fetchall()

    changes, dropped, archived, requeued = [], 0, 0, 0
    for r in rows:
        new = utils.direction_of(r["src_ip"], r["dst_ip"])
        if new == r["direction"]:
            continue
        changes.append((r["direction"], new))
        if new == "EXTERNAL":
            # 两端都在校外：根本不该进队列
            dropped += 1
            if not args.dry_run:
                archived += archive(r["report_path"])
                conn.execute(
                    """UPDATE daily_events SET direction=?, category='other', state='done',
                       is_processed=1, analysis_kind='skipped', report_path=NULL,
                       note='两端均在校外，方向修正后跳过' WHERE fingerprint=?""",
                    (new, r["fingerprint"]),
                )
        else:
            requeued += 1
            if not args.dry_run:
                archived += archive(r["report_path"])
                conn.execute(
                    """UPDATE daily_events SET direction=?, category=NULL, state='pending',
                       is_processed=0, analysis_kind=NULL, report_path=NULL,
                       processed_at=NULL, lease_until=NULL, worker=NULL,
                       note='方向修正后重跑' WHERE fingerprint=?""",
                    (new, r["fingerprint"]),
                )

    if not args.dry_run:
        conn.commit()

    import collections
    tally = collections.Counter(changes)
    print(f"{'[预演] ' if args.dry_run else ''}方向需要修正的事件：{len(changes)} 条")
    for (old, new), n in tally.most_common():
        print(f"  {old} → {new}: {n} 条")
    print(f"  其中两端均在校外（撤报告、标跳过）：{dropped} 条")
    print(f"  需要重跑（撤报告、退回队列）：{requeued} 条")
    if not args.dry_run:
        print(f"  已归档报告文件：{archived} 个 → {BAK}")
    conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())