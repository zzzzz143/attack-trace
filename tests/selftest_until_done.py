"""自测：--until-done 在认领被退回后，会不会自己再跑一轮。

这是个纯逻辑测试：`run()` 和数据源都用假的，只验证收敛循环的控制流——
队列跑空 → 复核 → 有退回 → 自动再来一轮 → 复核通过 → 退出 0。
不依赖数据库和数据源，秒级完成。

    python tests/selftest_until_done.py
"""
from __future__ import annotations

import io
import os as _os
import sys as _sys
import shutil
from pathlib import Path

_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_sys.stdout.reconfigure(encoding="utf-8", errors="replace")

import config
import main_orchestrator as mo
import claim_audit

FP = "abc123def456"
DAY = "2026-11-02"


def main() -> int:
    tmp = Path(__file__).resolve().parent.parent / "_selftest_until_done"
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True, exist_ok=True)
    config.STATE_DB = str(tmp / "state.db")
    config.REPORT_DIR = str(tmp / "reports")
    (tmp / "reports").mkdir()

    conn = mo.connect_state()
    conn.execute(
        """INSERT INTO daily_events (fingerprint, alert_date, last_seen, direction, src_ip,
                                     src_port, dst_ip, dst_port, state, event_count,
                                     attack_name, severity, action, risk_score)
           VALUES (?, ?, ?, 'OUTBOUND', '222.195.81.1', 50000, '1.1.1.1', 443,
                   'pending', 1, '测试', 'low', 'alert', 10)""",
        (FP, DAY, f"{DAY} 12:00:00"),
    )
    conn.commit()

    only_file = tmp / "only.txt"
    only_file.write_text(FP, encoding="utf-8")

    runs: list[int] = []
    audits: list[int] = []

    def fake_run(alert_date=None, limit=None, dry_run=False, concurrency=None,
                 categories=None, out_dir=None, only=None, severities=None):
        runs.append(1)
        conn.execute("UPDATE daily_events SET state='done' WHERE fingerprint = ?", (FP,))
        conn.commit()
        return {"run_id": f"fake_{len(runs)}", "processed": 1, "remaining": 0,
                "needs_human": 0, "elapsed_sec": 0}

    # 第一次复核退回 2 条（把事件放回队列），第二次复核通过
    verdicts = [2, 0]

    def fake_audit(db_path=None, report_dir=None, evidence=None, reset_bad=False,
                   since=None, limit=0, workers=None, log=print):
        n = verdicts.pop(0) if verdicts else 0
        audits.append(n)
        if n:
            conn.execute("UPDATE daily_events SET state='pending' WHERE fingerprint = ?", (FP,))
            conn.commit()
        return {"checked": 5, "ok": 5 - n, "bad": n, "requeued": n if reset_bad else 0,
                "handed_off": 0, "skipped": 0, "results": []}

    mo.run = fake_run
    claim_audit.audit_claims = fake_audit

    rc = mo.main(["--date", DAY, "--until-done", "--skip-preflight",
                  "--only-file", str(only_file), "--concurrency", "1"])
    conn.close()

    ok = True
    def check(cond: bool, msg: str) -> None:
        nonlocal ok
        print(("  [√] " if cond else "  [×] ") + msg)
        ok = ok and cond

    print("退回后自动重跑：")
    check(len(runs) == 2, f"run() 被调用 2 次（实际 {len(runs)}）")
    check(audits[:2] == [2, 0], f"复核先退回再通过（实际 {audits}）")
    check(rc == 0, f"最终退出码 0（实际 {rc}）")
    print("\n" + ("自测通过" if ok else "自测失败"))
    shutil.rmtree(tmp, ignore_errors=True)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())