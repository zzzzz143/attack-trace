"""网段判定自检：纯函数，不连数据库。

跑法：python selftest_nets.py
任何一条不符合预期就直接退出码 1，方便接进 CI 或提交前手动跑一遍。

这组用例不是凑数，每一条都对应一个真实踩过的坑：
  * 211.86.10.1 / 222.195.10.1 / 114.214.10.1 —— 旧版按 /16 前缀判定会把
    南京地区其他学校的地址算成本校资产，这里明确要求判成 None。
  * 218.22.21.5 / 210.45.226.36 —— NAT 出口池，必须既算"内部"又能被
    is_nat_egress 单独识别出来，否则出向事件会被当成校外攻击源。
  * 100.64.x —— CGNAT 不是校园公网段，is_campus_public 必须为 False。
"""

from __future__ import annotations

import sys

import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
import config
import utils

# (ip, scope, is_campus_public, is_nat_egress, is_private_or_campus, 说明)
CASES: list[tuple[str, str | None, bool, bool, bool, str]] = [
    # 学校自有段（RDAP 直接登记给 USTC）
    ("202.38.64.5", "owned", True, False, True, "USTC-CN 段"),
    ("202.141.160.1", "owned", True, False, True, "SG-USTC 段，旧版漏了这一段"),
    # CERNET 共享段内实测在用的子段
    ("202.38.96.188", "inferred", True, False, True, "BRAS 管理地址"),
    ("210.45.70.21", "inferred", True, False, True, "210.45.64.0/18 内"),
    ("211.86.154.219", "inferred", True, False, True, "211.86.144.0/20 内"),
    # 222.195.81.x 经 iwan_flow 验证是校园 CGNAT 出口（每个地址背后约 180 人），
    # 不能按"普通在用网段"对待，否则会把共享出口当成能直接指人的公网地址
    ("222.195.81.49", "nat_egress", True, True, True, "222.195.64.0/19 内的 CGNAT 出口"),
    ("211.86.159.61", "nat_egress", True, True, True, "单位出口：固定 IP 后面还有 13 台设备"),
    ("114.214.176.10", "inferred", True, False, True, "114.214.160.0/19 内"),
    ("114.214.200.1", "inferred", True, False, True, "114.214.192.0/18 内"),
    # NAT 出口池
    ("218.22.21.5", "nat_egress", True, True, True, "电信线路出口"),
    ("210.45.226.36", "nat_egress", True, True, True, "盛网后门出口"),
    # NAT 网关内侧
    # 210.45.118.x 原以为"NAT 设备内侧接口"，nat_logs 证实它是 nat_address：
    # 每个地址一小时服务 1,050+ 个 100.65.x 用户，是 NAT 链上的共享出口
    ("210.45.118.11", "nat_egress", True, True, True, "eduroam 共享出口，约 1,070 人共用"),
    # 孤立出口：整段是自有段/校外段，不代表每个地址都是主机
    ("202.141.176.10", "nat_egress", True, True, True, "自有 /19 里的出口，6,600 源"),
    ("202.141.176.11", "owned", True, False, True, "同 /24 邻居仍是普通自有地址"),
    ("218.104.71.166", "nat_egress", True, True, True, "电信另一条 /16 上的校内出口"),
    # 访客无线池（第 7 类）：固定公网地址 + 几十台不认证设备。
    # 它落在学校自有 /19 里，只按网段判会得到 owned，把 NAT 说成一台主机。
    ("202.141.180.102", "guest_nat", True, False, True, "访客池：45 个 MAC，账号一律 N/A"),
    ("202.141.184.146", "guest_nat", True, False, True, "访客池第二个 /22"),
    ("202.141.191.187", "guest_nat", True, False, True, "访客池第三个 /22 的尾部"),
    ("202.141.179.1", "owned", True, False, True, "同 /19 内、访客池外，仍是自有地址"),
    # 同区域其他学校的地址：不能算本校
    ("211.86.10.1", None, False, False, False, "211.86.0-143 属南京地区其他学校"),
    ("222.195.10.1", None, False, False, False, "222.192-194 属其他单位"),
    ("114.214.10.1", None, False, False, False, "114.214.0-159 不在校内实测范围"),
    ("210.45.10.1", None, False, False, False, "210.45.0-63 不在校内实测范围"),
    # CGNAT：内部但不属于"校园公网段"
    ("100.64.136.90", None, False, False, True, "RFC6598，NAT 内侧"),
    ("100.65.22.83", None, False, False, True, "RFC6598，NAT 内侧"),
    # 校外
    ("8.8.8.8", None, False, False, False, "普通公网"),
    ("218.22.99.1", "foreign", False, False, False, "电信安徽但不属于本校 NAT 段"),
    ("36.36.36.1", "foreign", False, False, False, "天威视讯，疑为假地址"),
    ("210.72.22.250", "foreign", False, False, False, "中科院 CSTNET"),
    # 私网
    ("10.20.36.1", None, False, False, True, "RFC1918"),
    ("192.168.1.1", None, False, False, True, "RFC1918"),
]

# (src, dst, 期望方向, 说明)
DIRECTIONS: list[tuple[str, str, str, str]] = [
    ("8.8.8.8", "202.38.64.5", "INBOUND", "校外打校内"),
    ("202.38.64.5", "8.8.8.8", "OUTBOUND", "校内访问校外"),
    ("218.22.21.5", "202.38.64.5", "INTERNAL", "NAT 出口到校内，旧版误判 INBOUND"),
    ("202.38.64.5", "218.22.21.5", "INTERNAL", "校内到 NAT 出口"),
    ("8.8.8.8", "218.22.21.5", "INBOUND", "校外连 NAT 出口，仍属入向"),
    ("202.38.64.5", "222.195.81.49", "INTERNAL", "两个校内公网段互访"),
]

# (ip, 期望的 NAT 链层级)
NAT_LAYERS: list[tuple[str, int]] = [
    ("202.38.64.5", 0),        # 普通公网主机
    ("100.64.136.90", 0),      # CGNAT 用户，不是出口
    ("210.45.118.11", 1),      # 单层出口，直接出网
    ("218.22.21.23", 1),       # 最外层出口
    ("218.104.71.166", 1),
    ("202.141.176.10", 1),
    ("222.195.81.103", 2),     # 中间层：后面还有 100.64.x 用户
    ("211.86.159.10", 2),
    ("202.141.180.102", 0),    # 访客池不在出向链上，不是"出口"
]

# 访客池专用断言：(ip, 期望 is_guest_nat, 期望 is_shared_nat)
GUESTS: list[tuple[str, bool, bool]] = [
    ("202.141.180.102", True, True),
    ("202.141.188.188", True, True),
    ("218.22.21.23", False, True),      # 出口池也是"共用"，但不是访客池
    ("222.195.81.103", False, True),
    ("202.141.179.1", False, False),    # 自有段普通主机
    ("202.38.64.5", False, False),
]

# (输入, 期望解析结果)
PARSE: list[tuple[str, str | None]] = [
    ("202.38.64.5", "202.38.64.5"),
    ("202.38.64.5:443", "202.38.64.5"),
    ("[2001:db8::1]:443", "2001:db8::1"),
    ("::ffff:202.38.64.5", "202.38.64.5"),
    ("", None),
    ("not-an-ip", None),
]


def main() -> int:
    failures: list[str] = []

    for ip, scope, campus, egress, internal, note in CASES:
        got = utils.campus_scope(ip)
        if got != scope:
            failures.append(f"{ip}: campus_scope={got!r} 期望 {scope!r}（{note}）")
        if utils.is_campus_public(ip) != campus:
            failures.append(f"{ip}: is_campus_public={utils.is_campus_public(ip)} 期望 {campus}（{note}）")
        if utils.is_nat_egress(ip) != egress:
            failures.append(f"{ip}: is_nat_egress={utils.is_nat_egress(ip)} 期望 {egress}（{note}）")
        if utils.is_private_or_campus(ip) != internal:
            failures.append(
                f"{ip}: is_private_or_campus={utils.is_private_or_campus(ip)} 期望 {internal}（{note}）"
            )

    for src, dst, want, note in DIRECTIONS:
        got = utils.direction_of(src, dst)
        if got != want:
            failures.append(f"direction_of({src}, {dst})={got} 期望 {want}（{note}）")

    for raw, want in PARSE:
        addr = utils.parse_addr(raw)
        got = str(addr) if addr is not None else None
        if got != want:
            failures.append(f"parse_addr({raw!r})={got!r} 期望 {want!r}")

    # 两层 NAT：中间层（222.195.81 / 211.86.159）后面还挂着用户，必须再走一跳。
    # 把中间层当最终出口，反查会停在池地址上，报告写成"该出口没有账号"。
    for ip, want in NAT_LAYERS:
        got = utils.nat_layers(ip)
        if got != want:
            failures.append(f"{ip}: nat_layers={got} 期望 {want}（NAT 链层级）")

    # 访客池：按 IP 找不到人，只能给 MAC。is_shared_nat 上层用它决定能不能按源聚合。
    for ip, want_guest, want_shared in GUESTS:
        if utils.is_guest_nat(ip) != want_guest:
            failures.append(f"{ip}: is_guest_nat={utils.is_guest_nat(ip)} 期望 {want_guest}")
        if utils.is_shared_nat(ip) != want_shared:
            failures.append(f"{ip}: is_shared_nat={utils.is_shared_nat(ip)} 期望 {want_shared}")

    # 最外层出口必须齐全。早期版本只写了 3 个，218.22.21.0/24 里另外 8 个
    # 出口上的告警会少做一跳反查，停在池地址上。
    for host in config.NAT_BORDER_HOSTS:
        if not utils.is_nat_border(host):
            failures.append(f"{host}: is_nat_border=False，但它在 NAT_BORDER_HOSTS 里")
    for ip in ("218.22.21.2", "218.22.21.16", "218.22.21.23", "218.104.71.166", "202.141.176.10"):
        if not utils.is_nat_border(ip):
            failures.append(f"{ip}: 漏判最外层出口")
    if utils.is_nat_border("210.45.118.11"):
        failures.append("210.45.118.11 是单层出口，不该算最外层（它只需一跳）")

    # 访客地址的报告措辞不能出现"静态/台账绑定"这类误导
    for ip in ("202.141.180.102", "202.141.191.187"):
        text = utils.describe_ip(ip)
        if "访客" not in text:
            failures.append(f"{ip}: describe_ip={text!r} 未标明访客共用")

    total = (
        len(CASES) * 4 + len(DIRECTIONS) + len(PARSE) + len(NAT_LAYERS)
        + len(GUESTS) * 2 + len(config.NAT_BORDER_HOSTS) + 6 + 2
    )
    if failures:
        print(f"FAIL（{len(failures)}/{total}）")
        for f in failures:
            print("  -", f)
        return 1

    print(f"OK（{total} 项断言全部通过）")
    print(f"  自有段 {len(config.CAMPUS_OWNED_CIDRS)} 条 / 实测段 {len(config.CAMPUS_INFERRED_CIDRS)} 条"
          f" / 出口池 {len(config.NAT_EGRESS_CIDRS)} 条 / 网关 {len(config.NAT_GATEWAY_CIDRS)} 条")
    return 0


if __name__ == "__main__":
    sys.exit(main())