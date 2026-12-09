"""网段常量 vs 八类清单的一致性自检（这一层是防止两边漂移的闸门）。

背景：网段常量是人手写的（`config.CAMPUS_*_CIDRS` / `NAT_EGRESS_CIDRS`），
八类是脚本从证据扫出来的（`data/公网IP_八类分类_明细.csv`）。两者必然漂移，
所以要有人盯着。2026-11 就漂过一次：`222.195.81.0/24` 被常量整段划成 CGNAT
中间层，而清单里 `.225–.243` 是 12 台真实有线设备（nat_logs 里零转换记录），
这 12 台被当成了出口，出向分析会去做不存在的 NAT 还原。

四条检查：
  1. 清单里的地址必须都落在配置的网段里（越界 = 常量漏段）；
  2. 出口/中间层常量段里出现的第 1/2/3 类地址，必须被清单否决
     （`is_shared_nat` 为 False、`nat_layers` 为 0）；
  3. 清单判成 NAT-* 的地址，`is_shared_nat` 必须为 True；
  4. 常量段里清单没有收录的地址，按常量仍判为共享。

第 2 条列出的是"冲突清单"：它是给人看的工单，不是失败条件——真正的失败
是"冲突了但没被否决"。
"""
from __future__ import annotations

import csv
import io
import ipaddress
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import config  # noqa: E402
import utils  # noqa: E402

if hasattr(sys.stdout, "buffer"):
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

FAILED = 0
DETAIL: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    global FAILED
    if ok:
        print(f"[OK] {name}")
    else:
        FAILED += 1
        print(f"[×] {name}  {detail}")
        DETAIL.append(f"{name}: {detail}")


def load_table() -> dict[str, tuple[int, str]]:
    rows = csv.DictReader(open("data/公网IP_八类分类_明细.csv", encoding="utf-8-sig"))
    out: dict[str, tuple[int, str]] = {}
    for r in rows:
        ip = r["IP"].strip()
        try:
            out[ip] = (int(r["类别"]), r["类别名称"])
        except (TypeError, ValueError):
            continue
    return out


def main() -> int:
    table = load_table()
    check("八类清单可读", len(table) > 20000, f"只有 {len(table)} 条")

    # ---- 1. 清单必须落在配置网段内 -------------------------------------
    all_cidrs = (config.CAMPUS_OWNED_CIDRS + config.CAMPUS_INFERRED_CIDRS
                 + config.NAT_EGRESS_CIDRS + config.GUEST_NAT_CIDRS
                 + getattr(config, "NAT_MIDDLE_CIDRS", ()))
    nets = [ipaddress.ip_network(c) for c in all_cidrs]
    outside = [ip for ip in table if not any(ipaddress.ip_address(ip) in n for n in nets)]
    check("清单地址全部落在配置网段内", not outside,
          f"{len(outside)} 条越界，样例 {outside[:5]}")

    # ---- 2. 出口/中间层段里的单主机判定必须被否决 -----------------------
    egress_nets = [ipaddress.ip_network(c) for c in
                   config.NAT_EGRESS_CIDRS + getattr(config, "NAT_MIDDLE_CIDRS", ())]
    conflicts = [(ip, cls) for ip, (cls, _n) in table.items()
                 if cls in (1, 2, 3) and any(ipaddress.ip_address(ip) in n for n in egress_nets)]
    print(f"[i] 冲突清单（常量当出口、清单判单主机）：{len(conflicts)} 个")
    for ip, cls in sorted(conflicts)[:20]:
        print(f"      {ip:<16} 第{cls}类")
    cap = [ip for ip, _cls in conflicts
           if utils.is_shared_nat(ip) or utils.nat_layers(ip) != 0]
    check("冲突地址都被清单否决（不再当出口）", not cap,
          f"{len(cap)} 个仍被判成出口: {cap[:5]}")

    # ---- 3. 清单判 NAT-* 的必须仍是共享 ---------------------------------
    nat_ips = [ip for ip, (_c, n) in table.items() if n.startswith(("NAT", "边界出口", "一层产物"))]
    wrong = [ip for ip in nat_ips if not utils.is_shared_nat(ip)]
    check("清单判为出口/共用的地址仍判共享", not wrong,
          f"{len(wrong)} 个判成了单主机: {wrong[:5]}")

    # ---- 4. 常量段内、清单没收录的地址仍按常量判共享 --------------------
    # 只抽样 /31 以上的段：/32 是单地址出口，+1/+254 会跑到邻居网段去
    unknown = [ip for n in egress_nets if n.num_addresses > 2
               for ip in (n.network_address + 1, n.network_address + n.num_addresses - 2)
               if str(ip) not in table]
    wrong2 = [ip for ip in unknown if not utils.is_shared_nat(ip)]
    check("常量段内未收录的地址仍判共享", not wrong2,
          f"{len(wrong2)} 个判成了单主机: {wrong2[:5]}")

    # ---- 5. 归属层与注册事实的对应关系 ---------------------------------
    # OWNED 必须落在 RDAP 登记给 USTC 的对象里；INFERRED 必须落在区域共享段里。
    # 这条防的是"拿区域段当自有段认领"——210.40.0.0/13、114.214.0.0/16、
    # 211.86.0.0/15、222.192.0.0/14 的 RDAP 对象都是 CERNET 南京/北京节点。
    def covered(cidr: str, kind: str) -> bool:
        net = ipaddress.ip_network(cidr)
        for block, _name, k, _note in config.CAMPUS_REGISTRY_BLOCKS:
            if k != kind:
                continue
            outer = ipaddress.ip_network(block)
            if net.subnet_of(outer):
                return True
        return False

    bad_owned = [c for c in config.CAMPUS_OWNED_CIDRS if not covered(c, "owned")]
    check("OWNED 段都在 RDAP 自有对象内", not bad_owned, f"越界: {bad_owned}")
    bad_inferred = [c for c in config.CAMPUS_INFERRED_CIDRS if not covered(c, "regional")]
    check("INFERRED 段都在区域共享段内", not bad_inferred, f"越界: {bad_inferred}")

    # 区域段内、又不在实测子段内的地址，措辞必须是"本校未观测到使用"，
    # 不能落成"校外公网地址"。
    probe = "210.45.239.5"
    text = utils.describe_scope(probe)
    check("区域段内未观测地址措辞正确", "未观测到使用" in text, text)
    check("区域段内未观测地址不算校外", "校外" not in text, text)

    print()
    # ---- 6. 冲突地址的合并口径必须跟着变 -------------------------------
    # 老逻辑下 .241 按「出口 + 端口」合并（一个 IP 拆成几十条）；
    # 清单判它是单台设备后，应该按源 IP 合并。
    import main_orchestrator as M

    def key(ip: str, port: str) -> tuple:
        return M._dedupe_key({"direction": "OUTBOUND", "src_ip": ip, "src_port": port,
                              "last_seen": "2026-11-02 12:00:00"})

    check("单主机地址按源 IP 合并", key("222.195.81.241", "40001") == ("222.195.81.241",),
          str(key("222.195.81.241", "40001")))
    check("出口地址仍按「出口+端口」合并", key("222.195.81.40", "40001")
          == ("222.195.81.40", "40001"), str(key("222.195.81.40", "40001")))

    print()
    if DETAIL:
        print("失败明细：")
        for line in DETAIL:
            print("   ", line)
    print("全部通过" if not FAILED else f"{FAILED} 项失败")
    return 1 if FAILED else 0


if __name__ == "__main__":
    raise SystemExit(main())