# -*- coding: utf-8 -*-
"""逐跳反查（l2_descend）自测：不连库，用假的查询结果验证判断逻辑。

要验证的是「什么时候该停、停在哪个结论上」，这是报告里最容易被误读的部分：
  · 端口只挂少数 MAC → 接入口，命中；
  · 对端不承载该 VLAN → 是过期邻居，必须停，不能继续往下走；
  · 对端表里没有这个 MAC → 上游有下游无，属于老化/漏采，不能编个端口出来。
"""
from __future__ import annotations

import io
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

import utils  # noqa: E402

MAC = "0000-ca26-4be2"
WA, WB = "2026-11-02 23:00:00", "2026-11-02 23:30:00"


class FakeDB:
    """按 SQL 里的特征片段返回预设结果，模拟设备库。"""

    def __init__(self, fanout, descs, peers, vlans, mac_ports, devices):
        self.fanout = fanout          # {(设备, 端口): MAC 数}
        self.descs = descs            # {(设备, 端口): 描述}
        self.peers = peers            # {(设备, 端口): LLDP 对端}
        self.vlans = vlans            # {(设备, VLAN): bool}
        self.mac_ports = mac_ports    # {设备: [端口]}
        self.devices = devices        # 设备库认识的设备名

    def __call__(self, sql, timeout=None):
        if "uniqExact(key)" in sql:
            dev = sql.split("device_name = '")[1].split("'")[0]
            port = sql.split("splitByWhitespace(value)[1] = '")[1].split("'")[0]
            return [[str(self.fanout[(dev, port)])]], ""
        if "netdev.device_interfaces" in sql:
            dev = sql.split("device_name = '")[1].split("'")[0]
            port = sql.split("key = '")[1].split("'")[0]
            return ([[self.descs[(dev, port)]]] if (dev, port) in self.descs else []), ""
        if "netdev.lldp_neighbors" in sql and "path = 'interface'" in sql:
            dev = sql.split("device_name = '")[1].split("'")[0]
            port = sql.split("trimBoth(value) = '")[1].split("'")[0]
            return ([[f"key-{dev}-{port}"]] if (dev, port) in self.peers else []), ""
        if "netdev.lldp_neighbors" in sql and "path = 'hostname'" in sql:
            key = sql.split("key = '")[1].split("'")[0]
            for (dev, port), peer in self.peers.items():
                if key == f"key-{dev}-{port}":
                    return [[peer]], ""
            return [], ""
        if "netdev.device_info" in sql and "toString(device_ip)" in sql:
            name = sql.split("device_name = '")[1].split("'")[0]
            return ([[self.devices[name]]] if name in self.devices else []), ""
        if "netdev.device_info" in sql and "LIKE '%" in sql:
            # 描述尾巴做后缀匹配（`S12504-96.158` → `Core-S12504-96.158`）
            suffix = sql.split("LIKE '%")[1].split("'")[0]
            hits = sorted({n for n in self.devices if n.endswith(suffix)})
            return [[n] for n in hits], ""
        if "netdev.device_info" in sql and "count()" in sql:
            name = sql.split("device_name = '")[1].split("'")[0]
            return [["1" if name in self.devices else "0"]], ""
        if "netdev.device_info" in sql and "device_ip" in sql:
            ip = sql.split("device_ip = '")[1].split("'")[0]
            for name, known_ip in self.devices.items():
                if known_ip == ip:
                    return [[name]], ""
            return [], ""
        if "netdev.device_info" in sql:
            name = sql.split("device_name = '")[1].split("'")[0]
            return ([[name]] if name in self.devices else []), ""
        if "netdev.vlan_info" in sql:
            dev = sql.split("device_name = '")[1].split("'")[0]
            vlan = sql.split("key = '")[1].split("'")[0]
            return [[("1" if self.vlans.get((dev, vlan)) else "0")]], ""
        if "netdev.mac_table" in sql and "key = '" in sql:
            dev = sql.split("device_name = '")[1].split("'")[0]
            return [[p] for p in self.mac_ports.get(dev, [])], ""
        return [], ""


_UNSET = object()


def run_case(name, db, start_dev, start_port, want_vlan, expect, ledger=_UNSET,
             note_has=()):
    """跑一次逐跳。ledger 给定时替换台账查询；ledger=None 表示台账不可用。"""
    original = utils.ch2_probe
    original_ledger = utils.device_ledger
    utils.ch2_probe = db
    if ledger is not _UNSET:
        utils.device_ledger = lambda ip, timeout=6: ledger
    try:
        hops = utils.l2_descend(start_dev, start_port, MAC, WA, WB, want_vlan=want_vlan)
    finally:
        utils.ch2_probe = original
        utils.device_ledger = original_ledger
    got = [(h["device"], h["port"], h["macs"], h["verdict"]) for h in hops]
    note = hops[-1].get("note", "") if hops else ""
    ok = got == expect
    missing = [w for w in note_has if w not in note]
    if missing:
        ok = False
    print(("  [√] " if ok else "  [×] ") + name)
    if not ok:
        print(f"      期望: {expect}  备注含: {list(note_has)}")
        print(f"      实际: {got}")
        print(f"      备注: {note}")
    return ok


LED_FAILED = {"hostname": "10.0.0.9", "typ": "H3C", "category": "switch",
              "status": "Failed", "ok": False, "found": True}
LED_OK = {"hostname": "10.0.0.9", "typ": "H3C", "category": "switch",
          "status": "OK", "ok": True, "found": True}
LED_ABSENT = {"hostname": "10.0.0.9", "found": False}


def main() -> int:
    ok = True

    # 1) 核心口的对端是接入交换机，接入交换机上命中一个只挂 1 个 MAC 的口
    db = FakeDB(
        fanout={("Core-1", "XGE2/0/7"): 500, ("Acc-1", "GE1/0/5"): 1},
        descs={("Core-1", "XGE2/0/7"): "Acc-10.0.0.2"},
        peers={},
        vlans={("Acc-1", "75"): True},
        mac_ports={"Acc-1": ["GE1/0/5"]},
        devices={"Acc-1": "10.0.0.2"},
    )
    ok &= run_case("两跳命中接入口", db, "Core-1", "XGE2/0/7", "75",
                   [("Core-1", "XGE2/0/7", 500, "down"), ("Acc-1", "GE1/0/5", 1, "access")])

    # 2) 对端不承载该 VLAN：这是过期邻居，必须停，不能走到无关设备上
    db = FakeDB(
        fanout={("Core-1", "XGE2/0/7"): 500},
        descs={("Core-1", "XGE2/0/7"): "Old-10.0.0.9"},
        peers={},
        vlans={("Old", "75"): False},
        mac_ports={"Old": ["GE1/0/1"]},
        devices={"Old": "10.0.0.9"},
    )
    ok &= run_case("对端不承载该 VLAN 时停住", db, "Core-1", "XGE2/0/7", "75",
                   [("Core-1", "XGE2/0/7", 500, "vlan_mismatch")])

    # 3) 对端表里没有这个 MAC：上游有下游无，判为老化/漏采，不给假端口
    db = FakeDB(
        fanout={("Core-1", "XGE2/0/7"): 500},
        descs={("Core-1", "XGE2/0/7"): "Acc-10.0.0.2"},
        peers={},
        vlans={("Acc-1", "75"): True},
        mac_ports={"Acc-1": []},
        devices={"Acc-1": "10.0.0.2"},
    )
    ok &= run_case("下游无记录时判老化", db, "Core-1", "XGE2/0/7", "75",
                   [("Core-1", "XGE2/0/7", 500, "stale")], ledger=LED_ABSENT,
                   note_has=["没有这台设备的登记"])

    # 4) 端口名带 AGING 后缀时也要能正确还原
    ok &= (utils._clean_port("GigabitEthernet1/0/52     AGING") == "GigabitEthernet1/0/52")
    ok &= (utils._clean_port("HGE0/0/25                Y") == "HGE0/0/25")
    print("  [√] 端口名状态后缀清理" if ok else "  [×] 端口名状态后缀清理")

    # 5) 对端只写了 IP、设备库没有它：台账 Failed / OK / 没登记 / 台账不可用，四种说法必须不同
    db_ip = FakeDB(
        fanout={("Core-1", "XGE2/0/7"): 500},
        descs={("Core-1", "XGE2/0/7"): "Old-10.0.0.9"},
        peers={}, vlans={}, mac_ports={}, devices={},   # 设备库不认识 10.0.0.9
    )
    ok &= run_case("对端 IP 未入库 + 台账采集失败", db_ip, "Core-1", "XGE2/0/7", "",
                   [("Core-1", "XGE2/0/7", 500, "open")], ledger=LED_FAILED,
                   note_has=["10.0.0.9", "采集失败", "修好采集"])
    ok &= run_case("对端 IP 未入库 + 台账采集正常", db_ip, "Core-1", "XGE2/0/7", "",
                   [("Core-1", "XGE2/0/7", 500, "open")], ledger=LED_OK,
                   note_has=["已纳管", "补采"])
    ok &= run_case("对端 IP 未入库 + 台账没登记", db_ip, "Core-1", "XGE2/0/7", "",
                   [("Core-1", "XGE2/0/7", 500, "open")], ledger=LED_ABSENT,
                   note_has=["没有这个管理 IP 的登记"])
    ok &= run_case("对端 IP 未入库 + 台账不可用", db_ip, "Core-1", "XGE2/0/7", "",
                   [("Core-1", "XGE2/0/7", 500, "open")], ledger=None,
                   note_has=["台账不可用"])

    # 6) 下游 MAC 表没记录：台账 Failed = 采集缺失，台账 OK = 真老化，不能混
    db_stale = FakeDB(
        fanout={("Core-1", "XGE2/0/7"): 500},
        descs={("Core-1", "XGE2/0/7"): "Acc-10.0.0.2"},
        peers={}, vlans={("Acc-1", "75"): True},
        mac_ports={"Acc-1": []},
        devices={"Acc-1": "10.0.0.2"},
    )
    ok &= run_case("下游无记录 + 台账采集失败", db_stale, "Core-1", "XGE2/0/7", "75",
                   [("Core-1", "XGE2/0/7", 500, "stale")],
                   ledger=LED_FAILED, note_has=["采集失败"])
    ok &= run_case("下游无记录 + 台账采集正常", db_stale, "Core-1", "XGE2/0/7", "75",
                   [("Core-1", "XGE2/0/7", 500, "stale")],
                   ledger=LED_OK, note_has=["MAC 已老化"])

    # 7) 描述写的是「设备名尾巴」（S12504-96.158）：后缀唯一命中就接上，不能只说"对端不明"
    db_suffix = FakeDB(
        fanout={("Core-1", "XGE2/0/7"): 25645,
                ("Core-S12504-96.158", "GE1/0/5"): 2},
        descs={("Core-1", "XGE2/0/7"): "S12504-96.158"},
        peers={}, vlans={("Core-S12504-96.158", "75"): True},
        mac_ports={"Core-S12504-96.158": ["GE1/0/5"]},
        devices={"Core-S12504-96.158": "10.0.0.158"},
    )
    ok &= run_case("描述尾巴唯一命中就继续下跳", db_suffix, "Core-1", "XGE2/0/7", "75",
                   [("Core-1", "XGE2/0/7", 25645, "down"),
                    ("Core-S12504-96.158", "GE1/0/5", 2, "access")])

    # 8) 同一个尾巴对上两台设备：宁可判"对端不明"，也不能随便挑一台
    db_amb = FakeDB(
        fanout={("Core-1", "XGE2/0/7"): 25645},
        descs={("Core-1", "XGE2/0/7"): "S12504-96.158"},
        peers={}, vlans={}, mac_ports={},
        devices={"Core-A-96.158": "10.0.0.11", "Core-B-96.158": "10.0.0.12"},
    )
    ok &= run_case("描述尾巴命中多台时不猜", db_amb, "Core-1", "XGE2/0/7", "",
                   [("Core-1", "XGE2/0/7", 25645, "open")],
                   note_has=["S12504-96.158", "没匹配到设备"])

    # 9) 聚合口只挂 1~2 个 MAC：不能判成终端接入口，要把原文说清楚
    db_agg = FakeDB(
        fanout={("Core-1", "BAGG1001"): 2},
        descs={("Core-1", "BAGG1001"): "ChangKuan-FeiXiang-20G"},
        peers={}, vlans={}, mac_ports={}, devices={},
    )
    ok &= run_case("聚合口不当终端接入口", db_agg, "Core-1", "BAGG1001", "",
                   [("Core-1", "BAGG1001", 2, "aggregate")],
                   note_has=["聚合口", "不是终端接入口", "现场核实"])

    # 10) 两台核心互相指着对方：不能 A→B→A 来回弹，要判环路停住
    db_loop = FakeDB(
        fanout={("Core-A", "BAGG1"): 9000, ("Core-B", "BAGG2"): 9000},
        descs={("Core-A", "BAGG1"): "Core-B", ("Core-B", "BAGG2"): "Core-A"},
        peers={}, vlans={}, mac_ports={"Core-B": ["BAGG2"]},
        devices={"Core-A": "10.0.0.1", "Core-B": "10.0.0.2"},
    )
    ok &= run_case("两台核心互指时判环路", db_loop, "Core-A", "BAGG1", "",
                   [("Core-A", "BAGG1", 9000, "down"),
                    ("Core-B", "BAGG2", 9000, "loop")],
                   note_has=["已经走过的设备", "绕圈"])

    print("逐跳反查自测：" + ("全部通过" if ok else "有失败项"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())