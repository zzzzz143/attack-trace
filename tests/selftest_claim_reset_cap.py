"""自测：同一条事件被退回超过上限后，应该转人工而不是无限退回。

认领核对连续不成立说明数据本身有歧义（两个来源打架），再退回也是来回转圈。
规则：第 1、2 次退回队列重分析，第 3 次（CLAIM_RESET_MAX）转 needs_human，
`--handoff` 能看到，不再自动重跑。

    python tests/selftest_claim_reset_cap.py
"""
from __future__ import annotations

import os as _os
import shutil
import sys as _sys
from pathlib import Path

_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_sys.stdout.reconfigure(encoding="utf-8", errors="replace")

import claim_audit
import config
import main_orchestrator as mo

FP = "cap0test0fingerprint"
DAY = "2026-11-02"


def main() -> int:
    tmp = Path(__file__).resolve().parent.parent / "_selftest_reset_cap"
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True, exist_ok=True)
    db_path = str(tmp / "state.db")

    conn = mo.connect_state(db_path)
    conn.execute(
        """INSERT INTO daily_events (fingerprint, alert_date, last_seen, direction, src_ip,
                                     src_port, dst_ip, dst_port, state, analysis_kind,
                                     report_path, event_count, attack_name, severity, action,
                                     risk_score, claim_resets)
           VALUES (?, ?, ?, 'OUTBOUND', '222.195.81.1', 50000, '1.1.1.1', 443,
                   'done', 'related', ?, 1, '测试', 'low', 'alert', 10, 0)""",
        (FP, DAY, f"{DAY} 12:00:00", str(tmp / "reports" / "outbound_someone_20261102_120000.md")),
    )
    conn.commit()
    conn.close()

    # 复核永远判"归到了别人"
    claim_audit._one = lambda row, account: (False, "归到了别人：otherguy", "otherguy @ 1.2.3.4")

    states: list[tuple[str, int, str]] = []
    ok = True

    def check(cond: bool, msg: str) -> None:
        nonlocal ok
        print(("  [√] " if cond else "  [×] ") + msg)
        ok = ok and cond

    for attempt in range(1, config.CLAIM_RESET_MAX + 1):
        # 模拟"又被一份报告认领了"，才有得核
        conn = mo.connect_state(db_path)
        if attempt > 1:
            conn.execute(
                "UPDATE daily_events SET analysis_kind='related', state='done', "
                "report_path=? WHERE fingerprint = ?",
                (str(tmp / "reports" / "outbound_someone_20261102_120000.md"), FP))
            conn.commit()
        stats = claim_audit.audit_claims(db_path=db_path, reset_bad=True, log=lambda *_: None)
        row = conn.execute(
            "SELECT state, claim_resets, note FROM daily_events WHERE fingerprint = ?", (FP,)
        ).fetchone()
        conn.close()
        states.append((row["state"], int(row["claim_resets"] or 0), row["note"] or ""))
        print(f"  第 {attempt} 次：state={row['state']} claim_resets={row['claim_resets']} "
              f"退回={stats['requeued']} 转人工={stats['handed_off']}")

    for i in range(1, config.CLAIM_RESET_MAX):
        check(states[i - 1][0] == "pending", f"第 {i} 次退回后回到队列")
        check(states[i - 1][1] == i, f"第 {i} 次退回记账为 {i}")
    last_state, last_n, last_note = states[-1]
    check(last_state == "needs_human", f"第 {config.CLAIM_RESET_MAX} 次转人工（实际 {last_state}）")
    check("转人工" in last_note, "转人工原因写进了 note")
    check("归到了别人：otherguy" in last_note, "note 里带上了复核判定的原因")

    conn = mo.connect_state(db_path)
    h = conn.execute("SELECT subject, reason, resolved FROM handoffs WHERE fingerprint = ?",
                     (FP,)).fetchone()
    conn.close()
    check(h is not None, "handoffs 表里有这条（--handoff 才看得见）")
    if h:
        check("认领核对连续" in (h["reason"] or ""), "handoff 原因写清了")

    print("\n" + ("自测通过" if ok else "自测失败"))
    shutil.rmtree(tmp, ignore_errors=True)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())