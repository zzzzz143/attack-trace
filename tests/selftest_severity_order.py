"""自测：排队顺序必须等级优先，`--severity` 过滤必须真的过滤。

两件事一起测，因为它们共用同一个 WHERE/ORDER BY：
  1. 一条 200 分的 MEDIUM 不能排在 10 分的 CRITICAL 前面；
  2. 指定 severities 时，别的等级一条都不能被取走。

    python tests/selftest_severity_order.py
"""
from __future__ import annotations

import os as _os
import shutil
import sys as _sys
from pathlib import Path

_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_sys.stdout.reconfigure(encoding="utf-8", errors="replace")

import main_orchestrator as mo

DAY = "2026-11-02"


def main() -> int:
    tmp = Path(__file__).resolve().parent.parent / "_selftest_severity"
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True, exist_ok=True)
    conn = mo.connect_state(str(tmp / "state.db"))

    rows = [
        ("fp_medium_high_score", "MEDIUM", 200, "intrusion"),
        ("fp_critical_low_score", "CRITICAL", 10, "other"),
        ("fp_high_mid", "HIGH", 60, "other"),
        ("fp_low_mid", "LOW", 70, "other"),
    ]
    for fp, sev, score, cat in rows:
        conn.execute(
            """INSERT INTO daily_events (fingerprint, alert_date, last_seen, direction, src_ip,
                                         src_port, dst_ip, dst_port, state, event_count,
                                         attack_name, severity, action, risk_score, category)
               VALUES (?, ?, ?, 'INBOUND', '1.1.1.1', 1, '2.2.2.2', 80, 'pending', 1,
                       '测试', ?, 'alert', ?, ?)""",
            (fp, DAY, f"{DAY} 12:00:00", sev, score, cat),
        )
    conn.commit()

    order = [r["fingerprint"] for r in mo.claim(conn, DAY, 10, "w_test")]
    # 第一次取走会打上租约，放回 pending 再测过滤
    conn.execute("UPDATE daily_events SET state='pending', worker=NULL, lease_until=NULL")
    conn.commit()
    print("派发顺序：", order)
    only_high = [r["fingerprint"] for r in mo.claim(conn, DAY, 10, "w_test2",
                                                    severities=["HIGH", "CRITICAL"])]
    print("只取 HIGH/CRITICAL：", only_high)
    conn.close()

    ok = True
    def check(cond: bool, msg: str) -> None:
        nonlocal ok
        print(("  [√] " if cond else "  [×] ") + msg)
        ok = ok and cond

    check(order[:2] == ["fp_critical_low_score", "fp_high_mid"],
          "CRITICAL、HIGH 排在 200 分的 MEDIUM 前面")
    check(order[-1] == "fp_low_mid", "LOW 排在最后，即便它分数比 CRITICAL 高")
    check(set(only_high) == {"fp_critical_low_score", "fp_high_mid"},
          "severities 过滤只取指定等级，一条不多一条不少")

    print("\n" + ("自测通过" if ok else "自测失败"))
    shutil.rmtree(tmp, ignore_errors=True)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())