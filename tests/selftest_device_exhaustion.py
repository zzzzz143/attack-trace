# -*- coding: utf-8 -*-
"""设备侧追溯「真穷尽」升级回归自测。

覆盖 7 项核心不变量：
  1. l1_bagg 聚合口物理成员穿透（逻辑 BAGG 无描述/LLDP 时，自动展开成员口下钻至接入口）；
  2. 陈旧人工描述导致 VLAN 不匹配时，自动回退同口承载该 VLAN 的现网 LLDP 邻居；
  3. 下游交换机多口命中同一 MAC 时，结合 stp_status 自动排除 DISCARDING/ALTERNATE 阻塞口；
  4. 首步 ARP 同设备绑定（防跨核心网关拼串）、超过 6 台候选交换机不截断、以及 descend 结果回写顶层 location；
  5. 虚拟化平台 OUI（如 VMware 00:50:56）在无下游纳管交换机的多 MAC 口上精准识别为 hypervisor 宿主机口；
  6. 大表护栏覆盖全部 netdev 亿级表（无时间字面量查询必须拦截）；
  7. Fail-Closed 铁律：共享出口即使 carrier=None 也严禁追公网交换机口；无 MAC 的路由边界不误判为 device_only。
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

import main_orchestrator  # noqa: E402
import utils  # noqa: E402


class MockNetdev:
    def __init__(self) -> None:
        self.arp_rows: list[list[str]] = []
        self.mac_table_rows: list[list[str]] = []
        self.fanout: dict[tuple[str, str], int] = {}
        self.descs: dict[tuple[str, str], str] = {}
        self.bagg_members: dict[tuple[str, str], list[str]] = {}
        self.lldp: dict[tuple[str, str], tuple[str, str]] = {}  # (dev, port) -> (hostname, mgmt_ip)
        self.vlans: dict[tuple[str, str], bool] = {}
        self.mac_ports: dict[str, list[str]] = {}
        self.stp_blocked: set[tuple[str, str]] = set()
        self.devices: dict[str, str] = {}

    def __call__(self, sql: str, timeout: float | None = None):
        if "FROM netdev.arp_table" in sql:
            return list(self.arp_rows), ""
        if "uniqExact(key) FROM netdev.mac_table" in sql:
            dev = sql.split("device_name = '")[1].split("'")[0]
            port = sql.split("splitByWhitespace(value)[1] = '")[1].split("'")[0]
            return [[str(self.fanout.get((dev, port), 0))]], ""
        if "FROM netdev.mac_table" in sql and "GROUP BY device_name, path, 3" in sql:
            return list(self.mac_table_rows), ""
        if "FROM netdev.mac_table" in sql and "SELECT DISTINCT splitByWhitespace" in sql:
            dev = sql.split("device_name = '")[1].split("'")[0]
            return [[p] for p in self.mac_ports.get(dev, [])], ""
        if "FROM netdev.l1_bagg" in sql:
            dev = sql.split("device_name = '")[1].split("'")[0]
            port = sql.split("key = '")[1].split("'")[0]
            return [[m] for m in self.bagg_members.get((dev, port), [])], ""
        if "FROM netdev.device_interfaces" in sql:
            dev = sql.split("device_name = '")[1].split("'")[0]
            port = sql.split("key = '")[1].split("'")[0]
            val = self.descs.get((dev, port), "")
            return ([[val]] if val else []), ""
        if "FROM netdev.lldp_neighbors" in sql and "path = 'interface'" in sql:
            dev = sql.split("device_name = '")[1].split("'")[0]
            port = sql.split("trimBoth(value) = '")[1].split("'")[0]
            return ([[f"nbr|{dev}|{port}"]] if (dev, port) in self.lldp else []), ""
        if "FROM netdev.lldp_neighbors" in sql and "path = 'hostname'" in sql:
            k = sql.split("key = '")[1].split("'")[0]
            _, dev, port = k.split("|", 2)
            h, _ip = self.lldp.get((dev, port), ("", ""))
            return ([[h]] if h else []), ""
        if "FROM netdev.lldp_neighbors" in sql and "path = 'mgmt_addr_v4'" in sql:
            k = sql.split("key = '")[1].split("'")[0]
            _, dev, port = k.split("|", 2)
            _h, mip = self.lldp.get((dev, port), ("", ""))
            return ([[mip]] if mip else []), ""
        if "FROM netdev.stp_status" in sql:
            dev = sql.split("device_name = '")[1].split("'")[0]
            out = []
            for (d, p) in self.stp_blocked:
                if d == dev:
                    out.append([p, "stp_state", "DISCARDING"])
            return out, ""
        if "FROM netdev.vlan_info" in sql:
            dev = sql.split("device_name = '")[1].split("'")[0]
            vlan = sql.split("key = '")[1].split("'")[0]
            return [["1" if self.vlans.get((dev, vlan)) else "0"]], ""
        if "FROM netdev.device_info" in sql and "LIKE '%" in sql:
            suf = sql.split("LIKE '%")[1].split("'")[0]
            hits = sorted({n for n in self.devices if n.endswith(suf)})
            return [[n] for n in hits], ""
        if "FROM netdev.device_info" in sql and "device_ip = '" in sql:
            ip = sql.split("device_ip = '")[1].split("'")[0]
            for n, dip in self.devices.items():
                if dip == ip:
                    return [[n]], ""
            return [], ""
        if "FROM netdev.device_info" in sql and "count()" in sql:
            dev = sql.split("device_name = '")[1].split("'")[0]
            return [["1" if dev in self.devices else "0"]], ""
        if "FROM netdev.device_info" in sql:
            dev = sql.split("device_name = '")[1].split("'")[0]
            return ([[dev]] if dev in self.devices else []), ""
        return [], ""


def main() -> int:
    ok = True

    def check(cond: bool, msg: str) -> None:
        nonlocal ok
        print(("  [√] " if cond else "  [×] ") + msg)
        if not cond:
            ok = False

    orig_probe = utils.ch2_probe

    try:
        # 1) l1_bagg 聚合口穿透 + 连字符设备名/管理 IP 后缀解析 + STP 阻塞口排除
        m1 = MockNetdev()
        m1.devices = {
            "Core-S12504-96.159": "202.38.96.159",
            "h3c-202-38-96-178": "202.38.96.178",
        }
        m1.fanout = {
            ("Core-S12504-96.159", "BAGG5"): 1200,
            ("h3c-202-38-96-178", "GE1/0/3"): 2,
        }
        m1.bagg_members = {("Core-S12504-96.159", "BAGG5"): ["HGE0/0/8(R)"]}
        m1.descs = {("Core-S12504-96.159", "HGE0/0/8"): "ODF-1A-NQ-96.178"}
        m1.vlans = {("h3c-202-38-96-178", "108"): True}
        m1.mac_ports = {"h3c-202-38-96-178": ["XGE1/0/52", "GE1/0/24", "GE1/0/3"]}
        m1.stp_blocked = {("h3c-202-38-96-178", "GE1/0/24")}
        utils.ch2_probe = m1
        hops1 = utils.l2_descend(
            "Core-S12504-96.159", "BAGG5", "b0c7-878d-7de3",
            "2026-12-08 16:00:00", "2026-12-08 16:30:00", want_vlan="108",
        )
        check(
            len(hops1) == 2 and hops1[0]["member_port"] == "HGE0/0/8"
            and hops1[1]["device"] == "h3c-202-38-96-178"
            and hops1[1]["port"] == "GE1/0/3" and hops1[1]["verdict"] == "access",
            f"l1_bagg 成员穿透 + 连字符后缀匹配 + STP 阻塞口排除: {[ (h['device'], h['port'], h['verdict']) for h in hops1 ]}",
        )

        # 2) 描述陈旧导致 VLAN 不匹配时，自动回退同口承载该 VLAN 的现网 LLDP 邻居（含 mgmt_addr_v4 反查）
        m2 = MockNetdev()
        m2.devices = {
            "Core-1": "202.38.96.159",
            "Old-SW": "202.38.96.173",
            "WuZhiLou-SW": "202.38.96.161",
        }
        m2.fanout = {("Core-1", "HGE0/0/14"): 3400, ("WuZhiLou-SW", "GE1/0/9"): 1}
        m2.descs = {("Core-1", "HGE0/0/14"): "Old-202.38.96.173"}
        m2.lldp = {("Core-1", "HGE0/0/14"): ("", "202.38.96.161")}
        m2.vlans = {("Old-SW", "172"): False, ("WuZhiLou-SW", "172"): True}
        m2.mac_ports = {"WuZhiLou-SW": ["GE1/0/9"]}
        utils.ch2_probe = m2
        hops2 = utils.l2_descend(
            "Core-1", "HGE0/0/14", "aabb-ccdd-eeff",
            "2026-12-08 16:00:00", "2026-12-08 16:30:00", want_vlan="172",
        )
        check(
            len(hops2) == 2 and hops2[1]["device"] == "WuZhiLou-SW" and hops2[1]["verdict"] == "access",
            f"陈旧描述 VLAN 失配时自动纠偏至 LLDP mgmt_addr_v4 对端: {[ (h['device'], h['verdict']) for h in hops2 ]}",
        )

        # 3) 首步 ARP 同设备绑定（防跨网关串行） + 超过 6 台候选不截断 + descend 回写顶层结论
        m3 = MockNetdev()
        m3.devices = {"Core-A": "202.38.96.158", "Core-B": "202.38.96.159", "Leaf-Z9": "10.20.1.9"}
        # Core-A 最新但无 interface，Core-B 带 interface；老代码会把 Core-A 的名字与 Core-B 的端口混拼
        m3.arp_rows = [
            ["Core-A", "mac", "1122-3344-5566", "2026-12-08 16:20:00"],
            ["Core-A", "vlan", "99", "2026-12-08 16:20:00"],
            ["Core-B", "mac", "1122-3344-5566", "2026-12-08 16:19:00"],
            ["Core-B", "interface", "XGE2/0/1", "2026-12-08 16:19:00"],
            ["Core-B", "vlan", "108", "2026-12-08 16:19:00"],
        ]
        # 构造 8 台候选交换机，把真正的接入交换机放在字母序靠后的第 8 个（测试旧代码 [:6] 截断修复）
        m3.mac_table_rows = []
        for idx in range(1, 8):
            sw = f"Agg-SW{idx}"
            m3.mac_table_rows += [[sw, "interface", "XGE1/0/1"], [sw, "vlan", "108"]]
            m3.fanout[(sw, "XGE1/0/1")] = 500
        m3.mac_table_rows += [["ZZZ-Access-SW", "interface", "XGE1/0/8"], ["ZZZ-Access-SW", "vlan", "108"]]
        m3.fanout[("ZZZ-Access-SW", "XGE1/0/8")] = 500
        m3.fanout[("Core-B", "XGE2/0/1")] = 800
        m3.fanout[("Leaf-Z9", "GE1/0/18")] = 1
        m3.descs = {("Core-B", "XGE2/0/1"): "Leaf-10.20.1.9"}
        m3.vlans = {("Leaf-Z9", "108"): True}
        m3.mac_ports = {"Leaf-Z9": ["GE1/0/18"]}
        utils.ch2_probe = m3
        dt3 = utils.device_trace("202.38.70.10", "2026-12-08 12:00:00", "2026-12-08 18:00:00")
        zzz_cand = next((c for c in dt3["candidates"] if c["device"] == "ZZZ-Access-SW"), None)
        check(
            dt3["arp_on"] == "Core-B" and dt3["arp_port"] == "XGE2/0/1" and dt3["arp_vlan"] == "108",
            f"ARP 同设备严格绑定（未与 Core-A 混拼）: arp_on={dt3['arp_on']}, port={dt3['arp_port']}, vlan={dt3['arp_vlan']}",
        )
        check(
            zzz_cand is not None and zzz_cand["macs"] == 500,
            f"第 8 台候选交换机未被 [:6] 截断: macs={zzz_cand['macs'] if zzz_cand else None}",
        )
        check(
            dt3["verdict"] == "direct" and dt3["access"]["device"] == "Leaf-Z9"
            and "Leaf-Z9 / GE1/0/18" in dt3["location"],
            f"l2_descend 结果已回写顶层 location: verdict={dt3['verdict']}, loc={dt3['location']}",
        )

        # 4) 虚拟化宿主机 OUI（VMware 00:50:56）识别为 hypervisor_trunk 而非低可信度二层域
        m4 = MockNetdev()
        m4.devices = {"Core-1": "202.38.96.159", "UPS-AC-SW": "10.10.1.2"}
        m4.arp_rows = [
            ["Core-1", "mac", "0050-56ba-78b0", "2026-12-08 16:10:00"],
            ["Core-1", "vlan", "1", "2026-12-08 16:10:00"],
        ]
        m4.mac_table_rows = [
            ["UPS-AC-SW", "interface", "Ethernet1/0/10"],
            ["UPS-AC-SW", "vlan", "1"],
        ]
        m4.fanout = {("UPS-AC-SW", "Ethernet1/0/10"): 181}
        utils.ch2_probe = m4
        dt4 = utils.device_trace("202.38.64.1", "2026-12-08 12:00:00", "2026-12-08 18:00:00")
        check(
            dt4["verdict"] == "hypervisor" and dt4["port_kind"] == "hypervisor_trunk"
            and "VMware" in dt4["vm_vendor"] and "宿主机" in dt4["location"],
            f"VMware OUI + 无下游交换机精准定性为宿主机物理口: verdict={dt4['verdict']}, loc={dt4['location']}",
        )
    finally:
        utils.ch2_probe = orig_probe

    # 5) 大表无界扫描护栏校验
    for tbl in ("netdev.mac_table", "netdev.routing_table", "netdev.vlan_info", "netdev.lldp_neighbors"):
        blocked = False
        try:
            utils.guard_sql(f"SELECT count() FROM {tbl}")
        except utils.CHError:
            blocked = True
        check(blocked, f"大表时间字面量护栏已拦截无界查询: {tbl}")

    # 6) Fail-Closed 铁律：共享 NAT 出口即使 carrier=None 也绝不直接追公网网关交换机口
    ev_shared = {"src_ip": "210.45.118.13", "last_seen": "2026-12-08 12:00:00"}
    sec = main_orchestrator._device_section(ev_shared, ident={"outcome": "no_record"}, carrier=None)
    check(sec is None, "共享 NAT 出口在 carrier=None 时仍被 Fail-Closed 门禁拦截，不误追网关交换机口")

    # 7) 无 MAC 的三层路由边界结果（verdict=routed）不误归入 device_only
    routed_dev = {"verdict": "routed", "mac": "", "route": {"router": "Core-GX", "matched_cidr": "202.38.81.0/25"}}
    kind_r, _reason_r = main_orchestrator.classify_unresolved({"outcome": "not_nat"}, routed_dev, carrier=False)
    check(kind_r == "exhausted", f"三层路由边界无 MAC 时保持 {kind_r}（不假冒已定位到单机设备）")

    print("\n设备侧追溯穷尽自测：" + ("全部通过" if ok else "存在失败项"))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
