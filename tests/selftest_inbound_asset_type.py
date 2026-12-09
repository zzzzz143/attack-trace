"""自测：入向报告的资产类型判定必须严格按八类公网 IP 清单走。

两件事：
  1. `utils.ip_verdict` 对清单里的地址给出清单原文结论，NAT 类一律判成"共用"；
  2. `analyze_inbound` 里设备库调用被 shared_exit 卡住——共用出口绝不去追
     交换机端口（写进报告就会让人去错机房）。

第 2 条是源码级不变量：报告要跑一遍 ClickHouse 才能验证，太慢也没必要，
这里直接盯住那一行，改坏了立刻报错。

    python tests/selftest_inbound_asset_type.py
"""
from __future__ import annotations

import os as _os
import sys as _sys
from pathlib import Path

_ROOT = Path(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
_sys.path.insert(0, str(_ROOT))
_sys.stdout.reconfigure(encoding="utf-8", errors="replace")

import utils  # noqa: E402


def main() -> int:
    ok = True

    def check(cond: bool, msg: str) -> None:
        nonlocal ok
        print(("  [√] " if cond else "  [×] ") + msg)
        ok = ok and cond

    print("一、清单终判")
    cases = [
        # IP, 期望 shared, 期望 kind 前缀
        ("210.45.118.13", True, "NAT-校园共用"),
        ("210.45.118.9", True, "NAT-校园共用"),
        ("222.195.81.88", True, "NAT"),
        ("202.38.95.110", False, "静态-有线"),
    ]
    for ip, want_shared, want_kind in cases:
        v = utils.ip_verdict(ip)
        check(v["shared"] is want_shared,
              f"{ip} shared={v['shared']}（期望 {want_shared}）")
        check(str(v["kind"]).startswith(want_kind),
              f"{ip} 类型={v['kind'] or '—'}（期望 {want_kind}…）")
        check(v["source"] == "八类清单", f"{ip} 判据来源={v['source']}")

    print("\n二、清单没收录的地址不能装成清单结论")
    v = utils.ip_verdict("210.45.67.11")
    check(v["source"] != "八类清单", f"210.45.67.11 来源={v['source']}（应为网段常量兜底）")
    check(v["kind"] == "", "未收录时 kind 留空，不编造类型")

    print("\n三、报告里共用出口必须绕开设备库")
    src = (_ROOT / "analyze_inbound.py").read_text(encoding="utf-8")
    check("if shared_exit:\n        device = {}\n    elif fixed_device_trace is not None:" in src,
          "device_trace 被 shared_exit 门控")
    check("NAT 端口级反查" in src,
          "共用出口有专门小节，说明跳出口、改反查")
    check("if graph.should_draw(risk_score) and not shared_exit:" in src,
          "共用出口不画溯源图（图上会被读成一台机器）")

    print("\n四、共用出口要接着反查到人，且必须按五元组")
    usrc = (_ROOT / "utils.py").read_text(encoding="utf-8")
    check("dest_port: Any = None," in usrc, "nat_atoms/natlog_atoms 支持 dest_port")
    check("AND destination_port = {int(dest_port)}" in usrc,
          "nat_logs 侧按目的端口过滤（端口会被十几个人复用）")
    insrc = (_ROOT / "analyze_inbound.py").read_text(encoding="utf-8")
    check("_reverse_shared(" in insrc, "共用出口有专门的端口级反查函数")
    check("src_port=ev.get(\"src_port\")" in (_ROOT / "main_orchestrator.py").read_text(encoding="utf-8"),
          "主流程把告警源端口传进反查（没有它只能退化成弱证据）")
    for tag in ("五元组唯一，可采信", "缺攻击者源端口", "不唯一，不采信", "超出容差"):
        check(tag in insrc, f"反查结论包含「{tag}」这一档")

    print("\n" + ("自测通过" if ok else "自测失败"))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
