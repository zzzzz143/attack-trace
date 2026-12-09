"""按八类口径给全量公网地址分类，输出「每类对应哪些网段 / 哪些 IP」。

八类（互斥，有优先级，不能随意调换顺序）：

  1 动态分配             BRAS 池，按时刻轮换，一个地址一天可能换几十个人
  2 静态分配（设备/账号） 固定绑定，长期持有
  3 网络设备占用         device_info 在管的交换机/AC/防火墙
  4 边界出口             实际在 nat_logs 里做过转换、且不是第一层产物的出口
  5 一层产物·直接出口     iwan 转出来的地址，本身就到互联网，不再二次转换
  6 一层产物·需再转       iwan 转出来的地址，还要被边界设备再转一次
  7 无线共用（访客 NAT）  固定 IP，背后几十台未认证设备
  8 未观测到/保留        地址存在（有 ARP）但窗口内无任何使用：无流量、无认证、无 NAT 转换；
                        或配置为 NAT 出口但一次都没启用

前置：非本校地址（天威视讯、中科院）单独剔除，不参与八类。

判定顺序之所以重要：210.45.118.x 既是 NAT 产物又是边界出口，必须先判第 5 类，
否则会被第 4 类吃掉；同理访客池地址必须先判第 7 类，否则会被"静态"吃掉。

输入：公网IP_类型判定_终版.csv（地址全集）
      _nat_egress.tsv（nat_logs 四天实际转换目标）
      _iwan_nat.tsv（iwan_flow 四天 NAT 池）
      公网IP固定校园设备清单.csv（device_info 在管设备）
输出：公网IP_八类分类.xlsx / _网段.csv / _明细.csv
"""

from __future__ import annotations

import csv
import ipaddress
import os
import sys
from collections import Counter, defaultdict

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE not in sys.path:
    sys.path.insert(0, BASE)

import config

DATA = os.path.join(BASE, "data")
REPORTS = os.path.join(BASE, "reports")

CATEGORIES = {
    1: "动态分配",
    2: "静态分配（设备/账号）",
    3: "网络设备占用",
    4: "边界出口",
    5: "一层产物·直接出口",
    6: "一层产物·需再转",
    7: "无线共用（访客 NAT）",
    8: "未观测到/保留",
}

# 访客无线池：三个 /22，共 3,072 个地址（单一来源见 config）
GUEST_NETS = tuple(ipaddress.ip_network(c) for c in config.GUEST_NAT_CIDRS)

# 配置为出口池、需要靠"有没有转换记录"区分第 4 类和第 8 类的段
NAT_CONFIGURED = tuple(
    ipaddress.ip_network(c)
    for c in ("218.22.21.0/24",) + tuple(config.NAT_INACTIVE_CIDRS)
)

# 第一层产物里直接就是出口的那批（第 5 类）
DIRECT_EGRESS_NETS = tuple(ipaddress.ip_network(c) for c in config.NAT_DIRECT_EGRESS_CIDRS)

# 明确非本校
FOREIGN_IPS = {"36.36.36.1", "210.72.22.250"}

# 证据窗口起点。改这里要和 tools/build_usage.py 的默认起止日保持一致，
# 否则"窗口内有认证"会和流量窗口对不上。
WINDOW_START = "2026-11-02"


def read_tsv_counts(path: str) -> dict[str, tuple[int, int]]:
    out: dict[str, tuple[int, int]] = {}
    if not os.path.isfile(path):
        return out
    with open(path, encoding="utf-8-sig") as fh:
        for line in fh:
            parts = line.rstrip("\n").split("\t")
            if len(parts) != 3:
                continue
            try:
                out[parts[0].strip()] = (int(parts[1]), int(parts[2]))
            except ValueError:
                continue
    return out


def load_devices() -> set[str]:
    path = os.path.join(DATA, "公网IP固定校园设备清单.csv")
    if not os.path.isfile(path):
        return set()
    with open(path, encoding="utf-8-sig") as fh:
        rows = list(csv.reader(fh))
    return {r[1].strip() for r in rows[1:] if len(r) > 1 and r[1].strip()}


def load_usage() -> dict[str, int]:
    """窗口内每个地址的会话数（NetFlow）。没有记录就是不等于"没人用"，
    但没有任何记录才叫"未观测到使用"——这是第 8 类的必要条件。"""
    path = os.path.join(DATA, "_usage.tsv")
    out: dict[str, int] = {}
    if not os.path.isfile(path):
        return out
    with open(path, encoding="utf-8-sig") as fh:
        for line in fh:
            parts = line.rstrip("\n").split("\t")
            if len(parts) != 2:
                continue
            try:
                out[parts[0].strip()] = int(parts[1])
            except ValueError:
                continue
    return out


def load_wlt() -> dict[str, tuple[int, str]]:
    """每个地址在 wlt_maps 里的（绑定过的账号数, 最后一次绑定时间）。

    `静态-绑定` 的原始判据是「有效绑定：某人」，那是取最新一条绑定记录。固定工位
    上的共用机（实验室机器、教室终端）会被很多人先后登录，取最新一条等于随机挑
    一个人——222.195.91.152 就是 16 个账号轮流登录。判据必须写明这一点，否则
    报告会拿这个地址去指一个恰好最后登录的人。

    最后绑定时间用来判第 8 类：判据写「窗口内无流量、无认证」，就必须真的查认证。
    114.214.197.93 在 11-06 还认证过，只因为没有 NetFlow 会话就被判成「未观测到
    使用」，是错的。
    """
    path = os.path.join(DATA, "_wlt_accounts.tsv")
    out: dict[str, tuple[int, str]] = {}
    if not os.path.isfile(path):
        return out
    with open(path, encoding="utf-8-sig") as fh:
        for line in fh:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 2:
                continue
            try:
                n_acc = int(parts[1])
            except ValueError:
                continue
            last = parts[3].strip() if len(parts) > 3 else ""
            out[parts[0].strip()] = (n_acc, last)
    return out


def in_any(addr, nets) -> bool:
    return any(addr in n for n in nets)


def classify(ip: str, row: dict, egress: dict, iwan: dict, devices: set,
             usage: dict[str, int], wlt: dict[str, int]) -> tuple[int, str]:
    """返回 (类别, 判据)。判据要能直接写进报告，说明"凭什么这么分"。"""
    addr = ipaddress.ip_address(ip)

    if ip in FOREIGN_IPS:
        return 0, "非本校地址，先从清单剔除"

    # ---- 4/5：边界出口与"直接当出口"的一层产物 ----
    if ip in egress:
        srcs, rows = egress[ip]
        if in_any(addr, DIRECT_EGRESS_NETS):
            return 5, f"nat_logs：iwan 产物直接出网，{srcs} 个内网源 / {rows} 条会话"
        return 4, f"nat_logs：最终出口，{srcs} 个内网源 / {rows} 条会话"

    # ---- 6：中间池，还要再转一次 ----
    if ip in iwan:
        srcs, rows = iwan[ip]
        return 6, f"iwan_flow：NAT 池成员，{srcs} 个内网源 / {rows} 条会话，需二次转换"

    # ---- 7：访客无线池 ----
    if in_any(addr, GUEST_NETS):
        macs = row.get("证据", "")
        return 7, f"访客无线池（{', '.join(str(n) for n in GUEST_NETS)}）；{macs[:60]}"

    # ---- 3：在管网络设备 ----
    if ip in devices:
        return 3, "device_info 在管网络设备"

    # ---- 8：配置成出口但窗口内没有转换记录 ----
    if in_any(addr, NAT_CONFIGURED) or in_any(addr, DIRECT_EGRESS_NETS):
        return 8, "配置为 NAT 出口池，但窗口内没有任何转换记录（已配置未启用）"

    # ---- 1 / 2：按认证库的判定 ----
    verdict = row.get("终判类型", "")
    first = row.get("初判类型", "")
    if verdict in ("动态-BRAS", "动态-轮换"):
        return 1, row.get("证据", "")[:90]
    if verdict == "静态-共享账号":
        # 访客池以外的"共享账号"其实是 BRAS 无线池，MAC 轮换是 DHCP 回收，不是共用
        return 1, "BRAS 无线池地址，MAC 轮换属 DHCP 回收（非访客共用）"
    if verdict.startswith("静态-") and verdict != "静态-其他":
        # 多人先后登录的固定机器：地址代表设备，不代表某个账号
        n_acc, _last = wlt.get(ip, (0, ""))
        if n_acc >= 3:
            return 2, f"共用设备：{n_acc} 个账号轮流登录，按 MAC/端口定机，不可按地址指人"
        return 2, row.get("证据", "")[:90]
    if first == "BRAS动态直分":
        return 1, "BRAS 动态分配"
    if verdict == "静态-其他" or not verdict:
        # 判"未观测到使用"必须拿证据：流量、认证、NAT 三样都要真的查过。
        # 服务器、哑终端本来就不做 802.1x，但它们可能跑着几百万条会话；
        # 反过来，认证过但没留下 NetFlow 会话的，也不是"没使用"。
        n = usage.get(ip, 0)
        if n > 0:
            return 2, f"有流量但无认证账号（窗口内 {n} 条会话，服务器/哑终端）"
        _n_acc, last = wlt.get(ip, (0, ""))
        if last and last[:10] >= WINDOW_START:
            return 2, f"窗口内有认证记录（最后 {last[:16]}），但无 NetFlow 会话"
        return 8, "有 ARP 记录，但窗口内无流量、无认证、无 NAT 转换"
    return 8, f"未归类（终判={verdict}）"


def main() -> None:
    universe_path = os.path.join(DATA, "公网IP_类型判定_终版.csv")
    with open(universe_path, encoding="utf-8-sig") as fh:
        universe = list(csv.DictReader(fh))

    egress = read_tsv_counts(os.path.join(DATA, "_nat_egress.tsv"))
    iwan = read_tsv_counts(os.path.join(DATA, "_iwan_nat.tsv"))
    devices = load_devices()
    usage = load_usage()
    wlt = load_wlt()

    results: list[dict] = []
    for row in universe:
        ip = (row.get("公网 IP") or "").strip()
        if not ip:
            continue
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        cat, why = classify(ip, row, egress, iwan, devices, usage, wlt)
        results.append({"ip": ip, "cat": cat, "why": why, "row": row})

    excluded = [r for r in results if r["cat"] == 0]
    kept = [r for r in results if r["cat"] != 0]

    by_cat: dict[int, list[dict]] = defaultdict(list)
    for r in kept:
        by_cat[r["cat"]].append(r)

    def collapse(items: list[str]) -> list[ipaddress.IPv4Network]:
        nets = [ipaddress.ip_network(f"{ip}/32") for ip in items]
        return list(ipaddress.collapse_addresses(nets))

    summary: list[dict] = []
    for cat in sorted(CATEGORIES):
        items = by_cat.get(cat, [])
        ips = sorted((r["ip"] for r in items), key=ipaddress.ip_address)
        nets = collapse(ips) if ips else []
        summary.append(
            {
                "类别": cat,
                "名称": CATEGORIES[cat],
                "IP数": len(ips),
                "网段数": len(nets),
                "主要网段": "; ".join(str(n) for n in nets[:8]) + (" …" if len(nets) > 8 else ""),
            }
        )

    write_csvs(summary, by_cat, collapse)
    write_xlsx(summary, by_cat, collapse, excluded)
    report(summary, by_cat, excluded)


def write_csvs(summary, by_cat, collapse) -> None:
    with open(os.path.join(DATA, "公网IP_八类分类_网段.csv"), "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["类别", "名称", "聚合网段", "该网段IP数"])
        for row in summary:
            cat = row["类别"]
            ips = sorted((r["ip"] for r in by_cat.get(cat, [])), key=ipaddress.ip_address)
            for net in collapse(ips):
                w.writerow([cat, CATEGORIES[cat], str(net), net.num_addresses if net.prefixlen < 32 else 1])

    with open(os.path.join(DATA, "公网IP_八类分类_明细.csv"), "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["IP", "类别", "类别名称", "判据", "MAC", "VLAN", "接入交换机", "初判", "终判"])
        for cat in sorted(CATEGORIES):
            for r in sorted(by_cat.get(cat, []), key=lambda x: ipaddress.ip_address(x["ip"])):
                row = r["row"]
                w.writerow([
                    r["ip"], cat, CATEGORIES[cat], r["why"],
                    row.get("MAC", ""), row.get("VLAN", ""), row.get("接入交换机", ""),
                    row.get("初判类型", ""), row.get("终判类型", ""),
                ])


def write_xlsx(summary, by_cat, collapse, excluded) -> None:
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Alignment, Font, PatternFill
        from openpyxl.utils import get_column_letter
    except ImportError:
        return

    wb = Workbook()
    head_fill = PatternFill("solid", fgColor="1F4E79")
    head_font = Font(color="FFFFFF", bold=True)

    def style(ws, widths):
        for idx, width in enumerate(widths, 1):
            ws.column_dimensions[get_column_letter(idx)].width = width
        for cell in ws[1]:
            cell.fill = head_fill
            cell.font = head_font
            cell.alignment = Alignment(horizontal="center", vertical="center")
        ws.freeze_panes = "A2"

    ws = wb.active
    ws.title = "汇总"
    ws.append(["类别", "名称", "IP数", "网段数", "主要网段"])
    for row in summary:
        ws.append([row["类别"], row["名称"], row["IP数"], row["网段数"], row["主要网段"]])
    ws.append([])
    ws.append(["已剔除（非本校）", "", len(excluded), "", "; ".join(r["ip"] for r in excluded)])
    style(ws, [8, 26, 10, 10, 90])

    ws2 = wb.create_sheet("类别网段")
    ws2.append(["类别", "名称", "聚合网段", "网段内IP数"])
    for row in summary:
        cat = row["类别"]
        ips = sorted((r["ip"] for r in by_cat.get(cat, [])), key=ipaddress.ip_address)
        for net in collapse(ips):
            ws2.append([cat, CATEGORIES[cat], str(net), net.num_addresses])
    style(ws2, [8, 26, 22, 12])

    ws3 = wb.create_sheet("IP明细")
    ws3.append(["IP", "类别", "类别名称", "判据", "MAC", "VLAN", "接入交换机", "初判", "终判"])
    for cat in sorted(CATEGORIES):
        for r in sorted(by_cat.get(cat, []), key=lambda x: ipaddress.ip_address(x["ip"])):
            row = r["row"]
            ws3.append([
                r["ip"], cat, CATEGORIES[cat], r["why"],
                row.get("MAC", ""), row.get("VLAN", ""), row.get("接入交换机", ""),
                row.get("初判类型", ""), row.get("终判类型", ""),
            ])
    style(ws3, [16, 8, 24, 70, 16, 8, 30, 16, 18])
    ws3.auto_filter.ref = f"A1:I{ws3.max_row}"

    wb.save(os.path.join(DATA, "公网IP_八类分类.xlsx"))


def report(summary, by_cat, excluded) -> None:
    lines = ["八类分类结果", ""]
    for row in summary:
        lines.append(f"{row['类别']}. {row['名称']}: {row['IP数']} 个 IP / {row['网段数']} 个网段")
    lines.append("")
    lines.append(f"剔除（非本校）: {len(excluded)} 个 —— " + ", ".join(r["ip"] for r in excluded))
    lines.append("")
    for cat in sorted(CATEGORIES):
        items = by_cat.get(cat, [])
        if not items:
            continue
        nets = list(ipaddress.collapse_addresses(
            [ipaddress.ip_network(f"{r['ip']}/32") for r in items]
        ))
        lines.append(f"=== {cat}. {CATEGORIES[cat]}（{len(items)}）===")
        for net in nets[:12]:
            lines.append(f"    {str(net):22s} {net.num_addresses:5d} 个地址")
        if len(nets) > 12:
            lines.append(f"    …… 其余 {len(nets)-12} 个网段见 Excel")
        lines.append("")
    with open(os.path.join(DATA, "公网IP_八类分类_汇总.txt"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


if __name__ == "__main__":
    main()