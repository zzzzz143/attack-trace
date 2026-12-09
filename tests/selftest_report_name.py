# -*- coding: utf-8 -*-
"""报告文件名 → 账号 的自测：不连库，只查解析规则。

这条规则错了，代价是"审计把所有认领都判成错的"：实测旧正则遇到
`outbound_demo_short_account_20261111_181637_397e3918.md` 会解析出
`demo_short_account_20261111_181637_397e3918.md`，于是 200 条抽查 200 条"归到了别人"，
`--reset-bad` 会把全部正确的认领退回队列，越跑越乱。
"""
from __future__ import annotations

import io
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

import claim_audit  # noqa: E402

CASES = [
    # (文件名, 期望账号)
    ("outbound_BA00000001_20261118_095346_99d11c26.md", "BA00000001"),
    ("outbound_demo_short_account_20261111_181637_397e3918.md", "demo_short_account"),
    ("outbound_demo_account_with_underscores_20261111_181637.md", "demo_account_with_underscores"),
    ("outbound_demo-mail-3@example.invalid_20261111_181637_397e3918.md", "demo-mail-3@example.invalid"),
    ("outbound_demo_account_02_20261112_192233_0a8d57df.md", "demo_account_02"),
    # 带路径（状态库里存的是绝对路径）
    (r"C:\Users\x\behavior_report\outbound\outbound_demo_account_03_20261111_181637_397e3918.md",
     "demo_account_03"),
]

ok = True
for name, expect in CASES:
    got = claim_audit._account_of(name)
    good = got == expect
    ok &= good
    print(f"  [{'OK' if good else '×'}] {Path(name).name} → {got!r}"
          + ("" if good else f" != {expect!r}"))

print()
print("报告名解析自测：" + ("全部通过" if ok else "存在失败"))
sys.exit(0 if ok else 1)