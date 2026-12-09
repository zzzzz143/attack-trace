# -*- coding: utf-8 -*-
"""Build NAT-vs-host classification workbook for the 17,727 campus public IPs."""
import csv, ipaddress, os, sys
from collections import Counter, defaultdict
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE not in sys.path:
    sys.path.insert(0, BASE)

import config

DATA = os.path.join(BASE, "data")
DETAIL = os.path.join(DATA, "公网IP全量清单_明细.csv")
BRAS = os.path.join(DATA, "_bras_ips.txt")
DEVS = os.path.join(DATA, "公网IP固定校园设备清单.csv")
OUT_XLSX = os.path.join(DATA, "公网IP_类型判定_NAT与直分.xlsx")
OUT_CSV = os.path.join(DATA, "公网IP_类型判定_明细.csv")

# 由端口描述确认的 NAT 出口网段 / NAT 网关地址段
NAT_EGRESS = {
    "218.22.21.0/24": "电信线路出口（Vlan10=DianXin，端点 eduroam_user_dq_nat-port1）",
    "210.45.226.0/24": "盛网后门出口（Vlan30=ShengWang-USTC-BackDoor，NATEDUROAM-NAT）",
    # 曾经当成"NAT 网关内侧"，nat_logs 证实它是 nat_address：16 个地址、1.95 万个
    # 100.65.x 源。按网关判会把上千人写成一台设备。
    "210.45.118.0/24": "eduroam 共享出口（Vlan311=eduroam_dq_user 的 NAT 外侧）",
}
NAT_GATEWAY: dict[str, str] = {}

# 访客无线池：固定公网地址 + 几十台不认证设备。必须排在 BRAS 之前判，
# 否则会被"BRAS 在线"盖成动态地址，进而当成能按 IP 指人的主机。
GUEST_CIDRS = config.GUEST_NAT_CIDRS

# 端口证据
EVIDENCE = [
    ("Core-S12504-96.158", "XGE2/0/39", "eduroam_user_dq_nat-port1", "3868-dd46-5a18", "218.22.21.0/24, 210.45.118.0/24"),
    ("Core-S12504-96.158", "Vlan320", "NATEDUROAM-NAT", "8061-6cf5-5601", "210.45.226.0/24"),
    ("Core-S12504-96.158", "Vlan321", "NATEDUROAM-BRAS", "8061-6cf5-5601", "—"),
    ("Core-S12504-96.158", "Vlan10", "DianXin（电信线路）", "—", "218.22.21.0/24, 202.141.160.0/24"),
    ("Core-S12504-96.158", "Vlan30", "ShengWang-USTC-BackDoor（盛网后门）", "—", "210.45.226.0/24"),
    ("Core-S12504-96.159", "Vlan321", "NATEDUROAM-BRAS-202.38.96.183", "8061-6cf5-4e01", "210.45.226.0/24"),
    ("Core-S12504-96.159", "Vlan43", "JiaoShi-NAT", "8061-6cf5-4e01", "—"),
    ("bras-202-38-96-188", "BAGG1", "WLAN-USTC-eduroam-NAT / BeiQu-B0021/25-XueShengSuShe", "c833-e58a-5d45", "114.214.176-231（用户地址）"),
    ("B21-202.38.96.185", "GE1/0/4", "JiaoShiNAT-GE1", "1496-2d8e-fe01", "—"),
    ("B21-202.38.96.185", "GE1/0/6", "JiaoShiNAT-GE0-202.38.70.252", "1496-2d8e-fe03", "—"),
    ("TuShuGuan-250", "GE1/0/24", "NAT_out", "d461-fe28-dd60", "—"),
]

DOMAINS = [
    ("Eth-Trunk1.196", 14219, 1), ("Eth-Trunk1.604", 9281, 3), ("Eth-Trunk1.199", 3977, 3862),
    ("Eth-Trunk1.187", 3738, 0), ("Eth-Trunk1.197", 2912, 2), ("Eth-Trunk1.186", 2553, 4),
    ("Eth-Trunk1.601", 1252, 1), ("Eth-Trunk1.191", 1244, 0), ("Eth-Trunk1.611", 1087, 1026),
    ("Eth-Trunk1.602", 986, 975), ("Eth-Trunk1.189", 737, 726), ("Eth-Trunk1.540", 359, 330),
    ("Eth-Trunk1.600", 184, 180), ("Eth-Trunk1.526", 107, 107), ("Eth-Trunk1.511", 96, 91),
]


def load_detail():
    with open(DETAIL, encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def load_bras():
    with open(BRAS, encoding="utf-8-sig") as f:
        return {l.strip() for l in f if l.strip()}


def load_devices():
    with open(DEVS, encoding="utf-8-sig") as f:
        return {r["公网 IP"].strip(): r for r in csv.DictReader(f) if r.get("公网 IP")}


def in_any(ip, mapping):
    a = ipaddress.ip_address(ip)
    for cidr, note in mapping.items():
        if a in ipaddress.ip_network(cidr):
            return cidr, note
    return None, None


def in_guest_pool(ip):
    a = ipaddress.ip_address(ip)
    return any(a in ipaddress.ip_network(c) for c in GUEST_CIDRS)


def classify(rows, bras, devs):
    out = []
    for r in rows:
        ip = r["IP 地址"].strip()
        typ = reason = conf = ""
        cidr, note = in_any(ip, NAT_EGRESS)
        if cidr:
            typ, reason, conf = "NAT出口", f"{note}（{cidr}）", "确定"
        else:
            cidr, note = in_any(ip, NAT_GATEWAY)
            if cidr:
                typ, reason, conf = "NAT网关内侧", f"{note}（{cidr}）", "确定"
            elif in_guest_pool(ip):
                typ, reason, conf = "NAT-访客共用", "vlan195 访客池：固定地址背后几十台不认证设备", "确定"
            elif ip in bras:
                typ, reason, conf = "BRAS动态直分", "BRAS 认证用户表 7 天内分配过该地址", "确定"
            elif ip in devs:
                d = devs[ip]
                typ, reason, conf = "静态-网络设备", f"device_info 采集到：{d['设备名称']}（{d['设备角色']}）", "确定"
            else:
                typ, reason, conf = "静态-其他", "不在 NAT 出口段、无 BRAS 会话、非纳管设备", "较确定"
        out.append((ip, typ, reason, conf, r))
    return out


def main():
    rows = load_detail()
    bras = load_bras()
    devs = load_devices()
    cls = classify(rows, bras, devs)
    cnt = Counter(c[1] for c in cls)
    total = len(cls)
    print("total", total, dict(cnt))

    wb = Workbook()
    thin = Side(style="thin", color="BFBFBF")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)
    hdr_fill = PatternFill("solid", fgColor="1F4E78")
    hdr_font = Font(bold=True, color="FFFFFF", size=10)
    title_font = Font(bold=True, size=14, color="1F4E78")
    sec_font = Font(bold=True, size=11, color="1F4E78")

    def header(ws, row, cols):
        for i, c in enumerate(cols, 1):
            cell = ws.cell(row=row, column=i, value=c)
            cell.fill = hdr_fill
            cell.font = hdr_font
            cell.alignment = Alignment(horizontal="center", vertical="center")
            cell.border = border

    # ---------- 汇总 ----------
    ws = wb.active
    ws.title = "汇总"
    ws["A1"] = f"校园网公网 IP 类型判定（共 {total} 个）"
    ws["A1"].font = title_font
    r = 3
    ws.cell(row=r, column=1, value="一、结论").font = sec_font
    r += 1
    header(ws, r, ["类型", "IP 数", "占比", "判定依据"])
    r += 1
    explain = {
        "NAT出口": "端口描述含 NAT/nat-out，地址落在 NAT 设备外侧口网段，不分配给认证用户",
        "NAT网关内侧": "NAT 设备内侧接口地址，属于设备自身而非终端",
        "BRAS动态直分": "bras_user_info 中作为 ip_address 出现，即认证用户/终端直接获得公网",
        "静态-网络设备": "netdev.device_info 有该地址的采集记录，是网管可达的设备",
        "静态-其他": "既非 NAT 出口、也无 BRAS 会话、又不是纳管设备，多为服务器/哑终端/历史地址",
    }
    order = ["NAT出口", "NAT网关内侧", "BRAS动态直分", "静态-网络设备", "静态-其他"]
    for k in order:
        n = cnt.get(k, 0)
        ws.cell(row=r, column=1, value=k)
        ws.cell(row=r, column=2, value=n).alignment = Alignment(horizontal="center")
        ws.cell(row=r, column=3, value=f"{n/total*100:.1f}%").alignment = Alignment(horizontal="center")
        ws.cell(row=r, column=4, value=explain[k])
        for c in range(1, 5):
            ws.cell(row=r, column=c).border = border
        r += 1

    r += 1
    ws.cell(row=r, column=1, value="二、NAT 出口网段").font = sec_font
    r += 1
    header(ws, r, ["网段", "说明", "清单内 IP 数", "地址容量"])
    r += 1
    for cidr, note in NAT_EGRESS.items():
        n = sum(1 for c in cls if c[1] == "NAT出口" and ipaddress.ip_address(c[0]) in ipaddress.ip_network(cidr))
        cap = ipaddress.ip_network(cidr).num_addresses
        ws.cell(row=r, column=1, value=cidr)
        ws.cell(row=r, column=2, value=note)
        ws.cell(row=r, column=3, value=n).alignment = Alignment(horizontal="center")
        ws.cell(row=r, column=4, value=cap).alignment = Alignment(horizontal="center")
        for c in range(1, 5):
            ws.cell(row=r, column=c).border = border
        r += 1

    r += 1
    ws.cell(row=r, column=1, value="三、端口证据（交换机端口描述直接标明 NAT）").font = sec_font
    r += 1
    header(ws, r, ["设备", "端口", "端口描述", "对端 MAC", "承载网段"])
    r += 1
    for dev, port, desc, mac, seg in EVIDENCE:
        ws.cell(row=r, column=1, value=dev)
        ws.cell(row=r, column=2, value=port)
        ws.cell(row=r, column=3, value=desc)
        ws.cell(row=r, column=4, value=mac)
        ws.cell(row=r, column=5, value=seg)
        for c in range(1, 6):
            ws.cell(row=r, column=c).border = border
        r += 1

    r += 1
    ws.cell(row=r, column=1, value="四、BRAS 域地址分配（3 小时快照）").font = sec_font
    r += 1
    header(ws, r, ["BRAS 接口", "在线用户", "拿公网 IP 的用户", "地址类型"])
    r += 1
    for iface, users, pubs in DOMAINS:
        ws.cell(row=r, column=1, value=iface)
        ws.cell(row=r, column=2, value=users).alignment = Alignment(horizontal="center")
        ws.cell(row=r, column=3, value=pubs).alignment = Alignment(horizontal="center")
        ws.cell(row=r, column=4, value="公网直分" if pubs > users * 0.5 else "100.64/10 私网（NAT）")
        for c in range(1, 5):
            ws.cell(row=r, column=c).border = border
        r += 1

    r += 1
    ws.cell(row=r, column=1, value="说明").font = sec_font
    r += 1
    for line in [
        "1. 数据来源：netdev.arp_table（7 天）、netdev.bras_user_info（7 天）、netdev.device_interfaces（端口描述）。",
        "2. 「BRAS动态直分」在 7 天内分配过 8,416 个地址，其中 1,530 个同时出现在 ARP 清单中；其余为当前已释放。",
        "3. NAT 出口地址不会出现在 bras_user_info 中——NAT 用户拿到的是 100.64.0.0/10，出口地址属于 NAT 设备。",
        "4. 判定以端口描述为准；端口描述来自交换机配置，是运维留痕，可信度高。",
        "5. 「静态-其他」16,121 个中有 16,115 个位于完全没有 BRAS 分配的 /24，属静态编址段（服务器/哑终端），不是已释放的 DHCP 地址。",
    ]:
        ws.cell(row=r, column=1, value=line)
        r += 1

    for col, w in zip("ABCDE", (22, 46, 16, 16, 30)):
        ws.column_dimensions[col].width = w

    # ---------- 分类明细 ----------
    ws2 = wb.create_sheet("分类明细")
    ws2["A1"] = f"公网 IP 类型判定明细（共 {total} 条）"
    ws2["A1"].font = title_font
    header(ws2, 2, ["序号", "公网 IP", "类型", "判定依据", "置信度", "MAC", "VLAN", "接入交换机", "接入端口"])
    for i, (ip, typ, reason, conf, r0) in enumerate(sorted(cls, key=lambda x: ipaddress.ip_address(x[0])), 1):
        ws2.cell(row=i + 2, column=1, value=i).alignment = Alignment(horizontal="center")
        ws2.cell(row=i + 2, column=2, value=ip)
        ws2.cell(row=i + 2, column=3, value=typ)
        ws2.cell(row=i + 2, column=4, value=reason)
        ws2.cell(row=i + 2, column=5, value=conf).alignment = Alignment(horizontal="center")
        ws2.cell(row=i + 2, column=6, value=r0["MAC"])
        ws2.cell(row=i + 2, column=7, value=r0["VLAN"]).alignment = Alignment(horizontal="center")
        ws2.cell(row=i + 2, column=8, value=r0["接入交换机"])
        ws2.cell(row=i + 2, column=9, value=r0["接入端口"])
    ws2.auto_filter.ref = f"A2:I{total + 2}"
    for col, w in zip("ABCDEFGHI", (7, 16, 14, 52, 8, 18, 8, 24, 20)):
        ws2.column_dimensions[col].width = w
    ws2.freeze_panes = "A3"

    wb.save(OUT_XLSX)

    with open(OUT_CSV, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["序号", "公网 IP", "类型", "判定依据", "置信度", "MAC", "VLAN", "接入交换机", "接入端口"])
        for i, (ip, typ, reason, conf, r0) in enumerate(sorted(cls, key=lambda x: ipaddress.ip_address(x[0])), 1):
            w.writerow([i, ip, typ, reason, conf, r0["MAC"], r0["VLAN"], r0["接入交换机"], r0["接入端口"]])

    print("saved", OUT_XLSX)
    print(dict(cnt))


if __name__ == "__main__":
    main()