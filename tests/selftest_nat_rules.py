# -*- coding: utf-8 -*-
"""NAT 归属规则自测（不连数据库，靠打桩）。

覆盖 `resolve_identity` 的两条新规则：
  1. 目的地址收敛：**只要给了目的地址就先按它收敛**（不再要求"端口上已经有两个
     候选"）；收敛到唯一一个才采信，收敛后仍多个仍然存疑；目的地址在流表里一条
     都没有时才整轮退回端口匹配；
  2. 结论分类：attributed / ambiguous / no_session / no_record。

这两条是整个改动里最容易出错的地方，而它们又必须在真实库上才跑得出来，
所以这里把数据源整个换掉，只验判定规则本身。
"""
import sys
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import utils  # noqa: E402
import main_orchestrator as mo  # noqa: E402

AT = "2026-11-02 14:04:04"
T0 = (datetime(2026, 11, 2, 14, 4, 4) - timedelta(hours=6)).strftime("%Y-%m-%d %H:%M:%S")
T1 = (datetime(2026, 11, 2, 14, 4, 4) + timedelta(hours=6)).strftime("%Y-%m-%d %H:%M:%S")


def atom(ip, gap, source="iwan_flow"):
    return {"cgnat_ip": ip, "gap_sec": gap, "flows": 1, "source": source}


def run(port_atoms, dest_atoms, accounts, with_dest=True):
    """port_atoms: 不带目的地址时的候选；dest_atoms: 带目的地址时的候选。

    accounts: {内网地址: 账号名或 None}，None 表示这个地址当时没有认证会话。
    """
    calls = []

    def fake_nat_atoms(ip, port, at, dest_ip=None, window_sec=5, limit=20):
        calls.append(dest_ip)
        if dest_ip is None:
            return list(port_atoms)
        return list(dest_atoms)

    def fake_identity(ip, t0=None, t1=None, at=None):
        name = accounts.get(ip)
        if not name:
            return None
        return {"username": name, "mac": "aabb-ccdd-eeff", "direct": False}

    saved = (utils.nat_atoms, utils.identity_by_ip, utils.appears_as_nat_carrier,
             utils.is_nat_egress, utils.is_nat_middle,
             utils.wlan_crosscheck, utils.wired_crosscheck)
    utils.nat_atoms = fake_nat_atoms
    utils.identity_by_ip = fake_identity
    utils.appears_as_nat_carrier = lambda *a, **k: True
    utils.is_nat_egress = lambda *a, **k: True
    utils.is_nat_middle = lambda *a, **k: False
    utils.wlan_crosscheck = lambda *a, **k: {"checked": False}
    utils.wired_crosscheck = lambda *a, **k: {"checked": False}
    try:
        return utils.resolve_identity(
            "222.195.81.88", 10949, T0, T1, at=AT,
            dest_ip="50.118.186.110" if with_dest else None), calls
    finally:
        (utils.nat_atoms, utils.identity_by_ip, utils.appears_as_nat_carrier,
         utils.is_nat_egress, utils.is_nat_middle,
         utils.wlan_crosscheck, utils.wired_crosscheck) = saved


def check(label, got, expect):
    ok = got == expect
    print(f"  [{'OK' if ok else '×'}] {label}: {got!r}" + ("" if ok else f" != {expect!r}"))
    return ok


ok = True
print("1) 端口上本来就唯一、目的地址查不到 → 退回端口匹配，仍然归到本人")
r, calls = run([atom("100.64.1.1", 3)], [], {"100.64.1.1": "alice"})
ok &= check("outcome", r["outcome"], "attributed")
ok &= check("账号", r["identity"]["username"], "alice")
ok &= check("是否收敛", r["dest_narrowed"], False)
ok &= check("查了两轮（先目的、后退回端口）", len(calls), 5)
ok &= check("最后一轮没有目的地址", calls[-1], None)

print("2) 端口上多个候选，目的地址收敛到唯一 → 采信")
r, calls = run(
    [atom("100.64.1.1", 3), atom("100.64.2.2", 9)],
    [atom("100.64.2.2", 9)],
    {"100.64.1.1": "alice", "100.64.2.2": "bob"},
)
ok &= check("outcome", r["outcome"], "attributed")
ok &= check("账号", r["identity"]["username"], "bob")
ok &= check("是否收敛", r["dest_narrowed"], True)

print("3) 端口上多个候选，目的地址收敛后仍多个 → 保持存疑，不采信")
r, calls = run(
    [atom("100.64.1.1", 3), atom("100.64.2.2", 9)],
    [atom("100.64.1.1", 3), atom("100.64.2.2", 9)],
    {"100.64.1.1": "alice", "100.64.2.2": "bob"},
)
ok &= check("outcome", r["outcome"], "ambiguous")
ok &= check("没归到人", r["identity"], None)
ok &= check("是否收敛", r["dest_narrowed"], False)

print("4) 目的地址收敛到唯一、但那个人当时没登录 → 不归因，如实写出来")
r, calls = run(
    [atom("100.64.1.1", 3), atom("100.64.2.2", 9)],
    [atom("100.64.9.9", 120)],
    {"100.64.1.1": "alice", "100.64.2.2": "bob", "100.64.9.9": None},
)
ok &= check("outcome", r["outcome"], "dest_unique")
ok &= check("唯一使用者", r["dest_unique"], "100.64.9.9")
ok &= check("没归到人", r["identity"], None)

print("5) 连流记录都没有 → no_record")
r, calls = run([], [], {})
ok &= check("outcome", r["outcome"], "no_record")

print("6) 不传目的地址（旧调用方式）→ 行为与改动前一致")
r, calls = run(
    [atom("100.64.1.1", 3), atom("100.64.2.2", 9)], [],
    {"100.64.1.1": "alice", "100.64.2.2": "bob"}, with_dest=False,
)
ok &= check("outcome", r["outcome"], "ambiguous")
ok &= check("没有第二遍", len(calls), 1)  # 第一个窗口就有候选，直接收敛，不再放宽

print("7) 追到内网地址且当时只有一个候选 → 算 device_only")
dev = {"mac": "105e-aedb-6353", "traced_ip": "10.10.6.7", "inner_unique": True, "error": ""}
kind, _ = mo.classify_unresolved({"outcome": "no_session"}, dev, True)
ok &= check("kind", kind, "device_only")

print("8) 追到内网地址但当时有多个候选 → 只当线索，不算 device_only")
dev = {"mac": "105e-aedb-6353", "traced_ip": "10.10.6.7", "inner_unique": False, "error": ""}
kind, _ = mo.classify_unresolved({"outcome": "no_session"}, dev, True)
ok &= check("kind", kind, "exhausted")

print("9) 只追到公网出口设备 → 那不是使用者的设备")
dev = {"mac": "aabb-ccdd-eeff", "error": ""}
kind, _ = mo.classify_unresolved({"outcome": "no_session"}, dev, True)
ok &= check("kind", kind, "exhausted")

print("10) 非 NAT 主机追到设备 → 仍是 device_only")
kind, _ = mo.classify_unresolved(
    {"outcome": "not_nat"}, {"mac": "aabb-ccdd-eeff", "error": ""}, False)
ok &= check("kind", kind, "device_only")

print("11) 内网候选抽取：只收私有地址、去重、目的地址收敛的排最前")
cands = mo._inner_candidates({
    "dest_unique": "10.10.6.7",
    "nearest": [atom("10.10.6.7", 5), atom("100.64.1.1", 9),
                atom("222.195.81.52", 20)],
}, "211.86.159.204")
ok &= check("候选", cands, ["10.10.6.7", "100.64.1.1"])


def iwan_atom(ip, gap, acct, unique=True, covers=True):
    """iWAN 门户用户：认证库里没有，只有网关流记录的 account 列。"""
    a = atom(ip, gap)
    a.update(account=acct, account_count=1 if unique else 2,
             covers=1 if covers else 0)
    return a


print("12) 认证库没有会话，但 iWAN 流记录里唯一且盖住告警时刻 → 归到这个账号")
r, _ = run(
    [iwan_atom("10.10.2.118", 6, "BA00000001")],
    [iwan_atom("10.10.2.118", 6, "BA00000001")],
    {"10.10.2.118": None},
)
ok &= check("outcome", r["outcome"], "attributed")
ok &= check("账号", r["identity"]["username"], "BA00000001")
ok &= check("账号来源", r["identity"]["source"], "iwan_flow")
ok &= check("仍是账号级证据", r["confidence"], "account_only")

print("13) 同一时刻这条流没盖住告警时刻 → 只当线索，不归因")
r, _ = run(
    [iwan_atom("10.10.2.118", 40, "BA00000001", covers=False)],
    [iwan_atom("10.10.2.118", 40, "BA00000001", covers=False)],
    {"10.10.2.118": None},
)
ok &= check("没归到人", r["identity"], None)
ok &= check("outcome", r["outcome"], "dest_unique")

print("14) 窗口内这个地址出现过两个账号 → 不猜")
r, _ = run(
    [iwan_atom("10.10.2.118", 6, "BA00000001", unique=False)],
    [iwan_atom("10.10.2.118", 6, "BA00000001", unique=False)],
    {"10.10.2.118": None},
)
ok &= check("没归到人", r["identity"], None)

print("15) iWAN 账号与认证库账号打架时，认证库优先（不覆盖既有结论）")
r, _ = run(
    [iwan_atom("100.64.1.1", 3, "BA00000001")],
    [iwan_atom("100.64.1.1", 3, "BA00000001")],
    {"100.64.1.1": "alice"},
)
ok &= check("账号", r["identity"]["username"], "alice")
ok &= check("来源不是 iWAN", r["identity"].get("source"), None)

print("16) 定位到设备但那一刻没有账号 → 说清是绑定空档，不是缺数据")
kind, why = mo.classify_unresolved(
    {"outcome": "not_nat", "owner_in_window": "hzl18356925855"},
    {"mac": "a036bca7d0b4", "error": ""}, False)
ok &= check("kind", kind, "device_only")
ok &= check("写明是空档", "绑定空档" in why, True)

print("17) 窗口内也确实没人用过这个地址 → 保持原来的说法")
kind, why = mo.classify_unresolved(
    {"outcome": "not_nat"}, {"mac": "a036bca7d0b4", "error": ""}, False)
ok &= check("kind", kind, "device_only")
ok &= check("原话不变", why, "已定位到设备（MAC / 端口），认证库里没有这个地址的账号")

print()
print("NAT 归属规则自测：" + ("全部通过" if ok else "存在失败"))
sys.exit(0 if ok else 1)