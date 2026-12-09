# -*- coding: utf-8 -*-
"""认领判定修复的自测（不连数据库，数据源全部打桩）。

覆盖两处修复：

1. `utils.ip_exclusive`：一个公网地址在窗口内是不是只归一个账号。
   轮转地址（实测 222.195.91.152 一个多月换过 16 个账号）必须判 False，
   否则结算阶段会按"整个 IP 在窗口内都是它的"把别人的告警整片并进来。

2. `utils._wireless_owner`：无线 syslog 是 720 秒一条的周期上报，
   不能用"±300 秒内有没有记录"判在线，要用相邻记录把会话拼出来。
"""
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import utils  # noqa: E402

T0, T1 = "2026-11-02 15:05:18", "2026-11-03 03:05:18"
AT = "2026-11-02 21:05:18"


def check(label, got, expect):
    ok = got == expect
    print(f"  [{'OK' if ok else '×'}] {label}: {got!r}" + ("" if ok else f" != {expect!r}"))
    return ok


ok = True

print("1) 无线日志 720 秒一条：告警落在两条记录中间也算在线")
rows = [("demo-mail-2@example.invalid", "aabb-ccdd-eeff", "2026-11-02 20:59:24"),
        ("demo-mail-2@example.invalid", "aabb-ccdd-eeff", "2026-11-02 21:11:24")]
owner = utils._wireless_owner(rows, AT, 1500, 300)
ok &= check("覆盖者", [u for u, _ in owner], ["demo-mail-2@example.invalid"])

print("2) 相邻记录间隔超过拼接上限 → 判不出，返回空")
rows = [("demo-mail-2@example.invalid", "aa", "2026-11-02 19:00:00"),
        ("demo-mail-2@example.invalid", "aa", "2026-11-02 21:00:00")]
ok &= check("覆盖者", utils._wireless_owner(rows, AT, 1500, 300), [])

print("3) 记录就在容差内 → 仍然算在线（点匹配继续有效）")
rows = [("demo-mail-2@example.invalid", "aa", "2026-11-02 21:03:00")]
ok &= check("覆盖者", [u for u, _ in utils._wireless_owner(rows, AT, 1500, 300)],
            ["demo-mail-2@example.invalid"])

print("4) 两个账号都被拼成在线 → 两个都返回，调用方不得采信")
rows = [("alice", "aa", "2026-11-02 21:00:00"), ("alice", "aa", "2026-11-02 21:10:00"),
        ("bob", "bb", "2026-11-02 21:01:00"), ("bob", "bb", "2026-11-02 21:09:00")]
ok &= check("覆盖者", sorted(u for u, _ in utils._wireless_owner(rows, AT, 1500, 300)),
            ["alice", "bob"])

print("5) 独占判定：只有本人 → True")
saved = (utils.ch, utils.maria_soft)
utils.ch = lambda *a, **k: [["yijiwei"]]
utils.maria_soft = lambda fn, default=None, timeout=None: {"yijiwei"}
ok &= check("exclusive", utils.ip_exclusive("222.195.91.152", T0, T1, account="yijiwei"), True)

print("6) 独占判定：窗口里还有别人（轮转地址）→ False")
utils.maria_soft = lambda fn, default=None, timeout=None: {"yijiwei", "sa23232073"}
ok &= check("exclusive", utils.ip_exclusive("222.195.91.152", T0, T1, account="yijiwei"), False)

print("7) 独占判定：查询失败 → None（调用方按 False 处理）")
utils.maria_soft = lambda fn, default=None, timeout=None: None
ok &= check("exclusive", utils.ip_exclusive("222.195.91.152", T0, T1, account="yijiwei"), None)

print("8) 独占判定：只有本人但同时要求别的账号 → False")
utils.maria_soft = lambda fn, default=None, timeout=None: {"yijiwei"}
ok &= check("exclusive", utils.ip_exclusive("222.195.91.152", T0, T1, account="sa23232073"), False)

print("9) 三路都查不到任何账号 → False（不能按整 IP 认领）")
utils.ch = lambda *a, **k: []
utils.maria_soft = lambda fn, default=None, timeout=None: set()
ok &= check("exclusive", utils.ip_exclusive("222.195.91.152", T0, T1, account="yijiwei"), False)

utils.ch, utils.maria_soft = saved

print("10) 轮转地址的结算：只认领本人时段内的事件，别人的事件留在队列")
import sqlite3  # noqa: E402
import main_orchestrator as mo  # noqa: E402

conn = sqlite3.connect(":memory:")
conn.row_factory = sqlite3.Row
conn.execute("""
    CREATE TABLE daily_events (
        fingerprint TEXT, alert_date TEXT, src_ip TEXT, src_port INTEGER,
        dst_ip TEXT, dst_port INTEGER, last_seen TEXT, state TEXT,
        is_processed INTEGER DEFAULT 0, processed_at TEXT, analysis_kind TEXT,
        lease_until TEXT, note TEXT)
""")
rows = [
    ("a1", "15:17:25", "sa23232073 的事件"),
    ("a2", "16:10:00", "yijiwei 的事件"),
    ("a3", "20:00:00", "yijiwei 的事件"),
]
for fp, clock, _ in rows:
    conn.execute(
        "INSERT INTO daily_events (fingerprint, alert_date, src_ip, src_port, dst_ip, dst_port,"
        " last_seen, state) VALUES (?,?,?,?,?,?,?, 'pending')",
        (fp, "2026-11-02", "222.195.91.152", 6330, "1.1.1.1", 443, f"2026-11-02 {clock}"),
    )
conn.commit()
covered = {
    "src_ip": "222.195.91.152", "spans_ip": "222.195.91.152",
    "t0": "2026-11-02 09:17:25", "t1": "2026-11-02 21:17:25",
    "ports": {}, "whole_ip": False,
    "spans": [("2026-11-02 15:59:14", "2026-11-02 21:17:25")],
}
n = mo._mark_covered(conn, "2026-11-02", covered, "abc123def456")
ok &= check("标记条数", n, 2)
left = [r[0] for r in conn.execute("SELECT fingerprint FROM daily_events WHERE state='pending'")]
ok &= check("留在队列的", left, ["a1"])

print("\n认领判定修复自测：" + ("全部通过" if ok else "存在失败"))
raise SystemExit(0 if ok else 1)