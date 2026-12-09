# -*- coding: utf-8 -*-
"""从 ClickHouse netdev.arp_table 导出全部公网 IP，按 CIDR 聚合，输出 Excel + CSV。"""
import csv, ipaddress, json, os, sys, urllib.parse, urllib.request

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)

import config

OUT = os.path.join(BASE, "data")
URL = "http://127.0.0.1:18002/"
PARAMS = {"user": config.CH2_USER, "password": config.CH2_PASS,
          "max_execution_time": "900", "send_progress_in_http_headers": "0"}

NOT_PRIVATE = """NOT (
      isIPAddressInRange(key,'10.0.0.0/8')
   OR isIPAddressInRange(key,'172.16.0.0/12')
   OR isIPAddressInRange(key,'192.168.0.0/16')
   OR isIPAddressInRange(key,'127.0.0.0/8')
   OR isIPAddressInRange(key,'169.254.0.0/16')
   OR isIPAddressInRange(key,'100.64.0.0/10')
   OR isIPAddressInRange(key,'224.0.0.0/4')
   OR isIPAddressInRange(key,'0.0.0.0/8')
   OR isIPAddressInRange(key,'255.255.255.255/32')
   OR isIPAddressInRange(key,'198.18.0.0/15')
   OR isIPAddressInRange(key,'192.0.0.0/24')
   OR isIPAddressInRange(key,'240.0.0.0/4'))"""

QUERY = f"""
SELECT
  key AS ip,
  argMaxIf(value, collection_time, path='mac')        AS mac,
  uniqExactIf(value, path='mac')                      AS mac_cnt,
  argMaxIf(value, collection_time, path='vlan')       AS vlan,
  argMaxIf(device_name, collection_time, path='mac')  AS switch_name,
  argMaxIf(value, collection_time, path='interface')  AS iface,
  uniqExact(toDate(collection_time))                  AS days,
  min(collection_time)                                AS first_seen,
  max(collection_time)                                AS last_seen
FROM netdev.arp_table
WHERE collection_time > now() - INTERVAL 7 DAY
  AND isIPv4String(key)
  AND {NOT_PRIVATE}
GROUP BY key
ORDER BY IPv4StringToNum(key)
FORMAT TSVWithNames
"""

def fetch(query):
    data = query.encode("utf-8")
    req = urllib.request.Request(URL + "?" + urllib.parse.urlencode(PARAMS), data=data, method="POST")
    with urllib.request.urlopen(req, timeout=1200) as r:
        return r.read().decode("utf-8", "replace")

print("querying ...", flush=True)
txt = fetch(QUERY)
lines = [l for l in txt.split("\n") if l.strip()]
print("rows:", len(lines) - 1, flush=True)

hdr = lines[0].split("\t")
rows = []
for line in lines[1:]:
    p = line.split("\t")
    rec = dict(zip(hdr, p))
    rows.append(rec)

# ---- 解析 IP 并聚合 ----
nets = []
for rec in rows:
    ip = rec["ip"].strip()
    try:
        nets.append(ipaddress.IPv4Network(ip + "/32"))
    except Exception:
        rec["_bad"] = True
rows = [r for r in rows if not r.get("_bad")]

collapsed = sorted(ipaddress.collapse_addresses(nets), key=lambda n: int(n.network_address))
print("collapsed blocks:", len(collapsed), flush=True)

ip_set = set(r["ip"] for r in rows)
# 给每个 IP 标注所属聚合段
owner = {}
for n in collapsed:
    for a in n:
        s = str(a)
        if s in ip_set:
            owner[s] = n

# ---- 统计 ----
from collections import Counter, defaultdict
by16 = Counter()
by24 = Counter()
by_days = Counter()
by_switch = Counter()
for r in rows:
    ip = r["ip"]
    parts = ip.split(".")
    by16[".".join(parts[:2]) + ".0.0/16"] += 1
    by24[".".join(parts[:3]) + ".0"] += 1
    by_days[int(r["days"])] += 1
    by_switch[r["switch_name"] or "(未知)"] += 1

# ---- Excel ----
from openpyxl import Workbook
from openpyxl.styles import Font, Alignment, PatternFill, Border, Side
from openpyxl.utils import get_column_letter

thin = Side(style="thin", color="D0D0D0")
border = Border(left=thin, right=thin, top=thin, bottom=thin)
TITLE_FILL = PatternFill("solid", fgColor="1F4E78")
HDR_FILL = PatternFill("solid", fgColor="2E75B6")
ALT = PatternFill("solid", fgColor="EAF1FB")

wb = Workbook()

def style_header(ws, rownum, ncols):
    for j in range(1, ncols + 1):
        c = ws.cell(row=rownum, column=j)
        c.font = Font(bold=True, color="FFFFFF", size=10)
        c.fill = HDR_FILL
        c.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        c.border = border
    ws.row_dimensions[rownum].height = 30

def title(ws, text, ncols, row=1):
    ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=ncols)
    c = ws.cell(row=row, column=1, value=text)
    c.font = Font(bold=True, size=13, color="FFFFFF")
    c.fill = TITLE_FILL
    c.alignment = Alignment(horizontal="center", vertical="center")
    ws.row_dimensions[row].height = 26

# ===== Sheet 1 汇总 =====
ws = wb.active
ws.title = "汇总"
ws.column_dimensions["A"].width = 30
ws.column_dimensions["B"].width = 14
ws.column_dimensions["C"].width = 52
title(ws, "校园网公网 IP 资产汇总（ARP 表，近 7 天）", 3)

r = 3
stats = [
    ("公网 IP 总数", len(rows), "去重后、排除了私网/保留地址"),
    ("聚合 CIDR 段数", len(collapsed), "最小 CIDR 精确合并结果"),
    ("涉及 /16 网段", len(by16), ""),
    ("涉及 /24 网段", len(by24), ""),
    ("关联接入交换机", len(by_switch), "同一 IP 可能被多台设备采集，取最后采集者"),
    ("全 8 日可见的 IP", by_days.get(8, 0), "7 天窗口覆盖 8 个自然日"),
    ("单 MAC 的 IP", sum(1 for x in rows if x["mac_cnt"] == "1"), "可视为一机一址"),
    ("多 MAC 的 IP", sum(1 for x in rows if x["mac_cnt"] not in ("1", "", "0")), "地址被多台设备复用"),
]
for k, v, note in stats:
    ws.cell(row=r, column=1, value=k).font = Font(size=10)
    c = ws.cell(row=r, column=2, value=v); c.font = Font(size=10, bold=True)
    c.alignment = Alignment(horizontal="center")
    ws.cell(row=r, column=3, value=note).font = Font(size=9, color="595959")
    for col in (1, 2, 3):
        ws.cell(row=r, column=col).border = border
    r += 1

r += 1
ws.cell(row=r, column=1, value="按 /16 分布").font = Font(bold=True, size=11, color="1F4E78"); r += 1
ws.cell(row=r, column=1, value="网段"); ws.cell(row=r, column=2, value="IP 数")
style_header(ws, r, 2); r += 1
for net, cnt in by16.most_common():
    ws.cell(row=r, column=1, value=net).font = Font(size=10)
    c = ws.cell(row=r, column=2, value=cnt); c.alignment = Alignment(horizontal="center")
    for col in (1, 2):
        ws.cell(row=r, column=col).border = border
    r += 1

r += 1
ws.cell(row=r, column=1, value="按在线天数分布").font = Font(bold=True, size=11, color="1F4E78"); r += 1
ws.cell(row=r, column=1, value="出现天数"); ws.cell(row=r, column=2, value="IP 数")
style_header(ws, r, 2); r += 1
for d in sorted(by_days):
    ws.cell(row=r, column=1, value=d).alignment = Alignment(horizontal="center")
    c = ws.cell(row=r, column=2, value=by_days[d]); c.alignment = Alignment(horizontal="center")
    for col in (1, 2):
        ws.cell(row=r, column=col).border = border
    r += 1

# ===== Sheet 2 网段聚合 =====
ws2 = wb.create_sheet("网段聚合")
H2 = ["序号", "CIDR", "起始 IP", "结束 IP", "命中 IP 数", "地址容量", "占用率", "主要接入设备"]
ws2.column_dimensions["A"].width = 6
ws2.column_dimensions["B"].width = 20
ws2.column_dimensions["C"].width = 16
ws2.column_dimensions["D"].width = 16
ws2.column_dimensions["E"].width = 11
ws2.column_dimensions["F"].width = 10
ws2.column_dimensions["G"].width = 9
ws2.column_dimensions["H"].width = 34
title(ws2, f"公网 IP 聚合网段（共 {len(collapsed)} 段，覆盖 {len(rows)} 个 IP）", len(H2))
for j, h in enumerate(H2, 1):
    ws2.cell(row=2, column=j, value=h)
style_header(ws2, 2, len(H2))

# 每段的主要接入设备
seg_switch = defaultdict(Counter)
for rec in rows:
    n = owner.get(rec["ip"])
    if n is not None:
        seg_switch[str(n)][rec["switch_name"] or "(未知)"] += 1

for i, n in enumerate(collapsed, 1):
    cnt = sum(1 for a in n if str(a) in ip_set)
    cap = n.num_addresses
    top_sw = seg_switch[str(n)].most_common(2)
    sw_txt = ", ".join(f"{s}({c})" for s, c in top_sw)
    vals = [i, f"{n.network_address}/{n.prefixlen}", str(n.network_address), str(n.broadcast_address),
            cnt, cap, f"{cnt/cap*100:.0f}%", sw_txt]
    for j, v in enumerate(vals, 1):
        c = ws2.cell(row=i + 2, column=j, value=v)
        c.border = border
        c.font = Font(size=10)
        c.alignment = Alignment(horizontal="center" if j in (1, 5, 6, 7) else "left")
        if i % 2 == 0:
            c.fill = ALT
ws2.freeze_panes = "A3"

# ===== Sheet 3 IP 明细 =====
ws3 = wb.create_sheet("IP明细")
H3 = ["序号", "IP 地址", "所属聚合段", "MAC", "MAC 数", "VLAN", "接入交换机", "接入端口",
      "7日在场天数", "首次出现", "最后出现"]
widths = [6, 16, 20, 18, 7, 7, 30, 16, 11, 21, 21]
for j, w in enumerate(widths, 1):
    ws3.column_dimensions[get_column_letter(j)].width = w
title(ws3, f"公网 IP 明细（共 {len(rows)} 条，按 IP 数值升序）", len(H3))
for j, h in enumerate(H3, 1):
    ws3.cell(row=2, column=j, value=h)
style_header(ws3, 2, len(H3))

rows_sorted = sorted(rows, key=lambda r: ipaddress.IPv4Address(r["ip"]))
for i, rec in enumerate(rows_sorted, 1):
    ip = rec["ip"]
    n = owner.get(ip)
    vals = [i, ip, f"{n.network_address}/{n.prefixlen}" if n else "",
            rec["mac"], rec["mac_cnt"], rec["vlan"], rec["switch_name"], rec["iface"],
            rec["days"], rec["first_seen"][:19], rec["last_seen"][:19]]
    for j, v in enumerate(vals, 1):
        c = ws3.cell(row=i + 2, column=j, value=v)
        c.border = border
        c.font = Font(size=9)
        c.alignment = Alignment(horizontal="center" if j in (1, 5, 6, 9) else "left")
        if i % 2 == 0:
            c.fill = ALT
ws3.freeze_panes = "C3"
ws3.auto_filter.ref = f"A2:{get_column_letter(len(H3))}{len(rows_sorted)+2}"

xlsx = os.path.join(OUT, "公网IP全量清单_含聚合网段.xlsx")
wb.save(xlsx)

# ===== CSV =====
csv1 = os.path.join(OUT, "公网IP全量清单_明细.csv")
with open(csv1, "w", newline="", encoding="utf-8-sig") as f:
    w = csv.writer(f)
    w.writerow(H3)
    for i, rec in enumerate(rows_sorted, 1):
        ip = rec["ip"]
        n = owner.get(ip)
        w.writerow([i, ip, f"{n.network_address}/{n.prefixlen}" if n else "",
                    rec["mac"], rec["mac_cnt"], rec["vlan"], rec["switch_name"], rec["iface"],
                    rec["days"], rec["first_seen"][:19], rec["last_seen"][:19]])

csv2 = os.path.join(OUT, "公网IP全量清单_网段聚合.csv")
with open(csv2, "w", newline="", encoding="utf-8-sig") as f:
    w = csv.writer(f)
    w.writerow(H2)
    for i, n in enumerate(collapsed, 1):
        cnt = sum(1 for a in n if str(a) in ip_set)
        w.writerow([i, f"{n.network_address}/{n.prefixlen}", str(n.network_address),
                    str(n.broadcast_address), cnt, n.num_addresses,
                    f"{cnt/n.num_addresses*100:.0f}%",
                    ", ".join(f"{s}({c})" for s, c in seg_switch[str(n)].most_common(2))])

print("saved:", xlsx, csv1, csv2)
print("total_ips", len(rows), "blocks", len(collapsed))