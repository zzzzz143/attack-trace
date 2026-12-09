# -*- coding: utf-8 -*-
"""生成 USTC 校园网公网IP固定设备清单（Excel + CSV + Markdown 报告）"""
import csv, os
from openpyxl import Workbook
from openpyxl.styles import Font, Alignment, PatternFill, Border, Side
from openpyxl.utils import get_column_letter

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")

# ip, name, model, vendor, role, layer, dev_type, version, release, uptime, ports, up, first_seen, last_seen, loc
ROWS = [
 ("202.38.90.253","h3c-202-38-90-253","h3c-e528","H3C","接入交换机",3,"LS51LTSR","5.20","1505P06","25",30,15,"2026-10-07 09:54:04","2026-11-06 11:29:39","—"),
 ("202.38.95.44","CENI-HF_WX5540X","h3c-wx5540x","H3C","无线控制器(AC)",1,"EWPXM1BSTX80","7.1.064","5489P02","29",21,7,"2026-10-07 09:54:09","2026-11-06 11:04:52","CENI 合肥节点"),
 ("202.38.96.108","Core-GX-S12504-96.108","h3c-s12504","H3C","核心交换机",1,"LSXM1SFT04F2","7.1.070","7634P09","172",282,203,"2026-10-07 09:53:22","2026-11-06 11:29:57","高新校区"),
 ("202.38.96.116","Core-HW12708-GuoJinYuan-96.116","huawei-s12708","Huawei","核心交换机",1,"S12708","5.170","","70",1154,1121,"2026-10-07 09:52:31","2026-11-06 11:04:46","国金院"),
 ("202.38.96.130","h3c-202-38-96-130","h3c-s5500","H3C","汇聚/接入交换机",3,"S5560X-54C-EI","7.1.070","6823","3",58,22,"2026-10-07 09:54:09","2026-11-06 11:29:39","—"),
 ("202.38.96.134","B15-SW-202.38.96.134","h3c-s5130","H3C","接入交换机",4,"S5130-52S-EI","7.1.045","3109P05","483",56,26,"2026-10-07 09:53:22","2026-11-06 11:29:57","B15 楼"),
 ("202.38.96.144","Core-CE6750H-96.144","huawei-s6750h","Huawei","核心/汇聚交换机",3,"S6750-H48Y8C","1.24.0.1","","",0,0,"2026-10-29 09:41:24","2026-11-06 11:05:28","—"),
 ("202.38.96.158","Core-S12504-96.158","h3c-s12504","H3C","核心交换机",1,"LSXM1SFT04F2","7.1.070","7634P09","172",220,110,"2026-10-07 09:53:24","2026-11-06 11:29:39","—"),
 ("202.38.96.159","Core-S12504-96.159","h3c-s12504","H3C","核心交换机",1,"LSXM1SFT04F2","7.1.070","7634P09","176",212,157,"2026-10-07 09:54:04","2026-11-06 11:29:52","—"),
 ("202.38.96.160","Core-S7503-Li4Lou-96.160","h3c-s7503","H3C","汇聚交换机",2,"LSQM1CTGS24QSFD0","7.1.070","7634P11","39",64,27,"2026-10-07 09:52:31","2026-11-06 11:29:52","四号楼"),
 ("202.38.96.161","Core-S7503-WuZhiLouC-96.161","h3c-s7503","H3C","汇聚交换机",2,"LSQM1TGS24FD0","7.1.070","7634P11","34",85,82,"2026-10-07 09:52:31","2026-11-06 11:29:39","物质楼C"),
 ("202.38.96.168","Core-S7503-WLZX-96.168","h3c-s7503","H3C","汇聚交换机",2,"LSQM1CTGS24QSFD0","7.1.070","7634P11","173",72,34,"2026-10-07 09:52:31","2026-11-06 11:29:52","网络中心"),
 ("202.38.96.169","D03-202.38.96.169","h3c-s6520","H3C","汇聚交换机",1,"S6520X-30QC-EI","7.1.070","1110P01","299",32,11,"2026-10-07 09:52:31","2026-11-06 11:04:48","D03 楼"),
 ("202.38.96.170","Core-S7503-ZhongQu-170","h3c-s7503","H3C","汇聚交换机",2,"LSQM1CTGS24QSFD0","7.1.070","7634P11","40",76,39,"2026-10-07 09:52:31","2026-11-06 11:29:39","中区"),
 ("202.38.96.171","h3c-202-38-96-171","h3c-s12504","H3C","核心交换机",1,"LSXM1SFT04F2","7.1.070","7634P09","175",122,71,"2026-10-07 09:54:03","2026-11-06 11:29:39","—"),
 ("202.38.96.172","Core-S7503-D0323-96.172","h3c-s7503","H3C","汇聚交换机",2,"LSQM1CTGS24QSFD0","7.1.070","7634P11","174",62,20,"2026-10-07 09:54:19","2026-11-06 11:30:10","D03-323"),
 ("202.38.96.173","Core-S7503-D0229-96.173","h3c-s7503","H3C","汇聚交换机",2,"LSQM1CTGS24QSFD0","7.1.070","7634P11","65",60,30,"2026-10-07 09:52:31","2026-11-06 11:29:39","D02-229"),
 ("202.38.96.174","Core-S7503-TaiHuLu-96.174","h3c-s7503","H3C","核心交换机",1,"LSQM1CTGS24QSFD0","7.1.070","7643P05","12",95,70,"2026-10-07 09:53:50","2026-11-06 11:29:39","太湖路"),
 ("202.38.96.175","Core-S7503-X0006-96.175","h3c-s7503","H3C","汇聚交换机",2,"LSQM1CTGS24QSFD0","7.1.070","7634P11","107",61,26,"2026-10-07 09:52:31","2026-11-06 11:29:39","X0006"),
 ("202.38.96.176","B03-202.38.96.176","h3c-s6800","H3C","汇聚交换机",1,"S6800-54QF","7.1.070","2510P02","457",61,21,"2026-10-07 09:54:05","2026-11-06 11:04:47","B03 楼"),
 ("202.38.96.177","Core-S7503-18CengLou-177","h3c-s7503","H3C","汇聚交换机",2,"LSQM1CTGS24QSFD0","7.1.070","7634P11","174",66,25,"2026-10-07 09:54:09","2026-11-06 11:29:55","18 层楼"),
 ("202.38.96.178","Core-S7503-NanQu-96.178","h3c-s7503","H3C","汇聚交换机",2,"LSQM1CTGS24QSFD0","7.1.070","7634P11","174",66,33,"2026-10-07 09:52:31","2026-11-06 11:29:39","南区"),
 ("202.38.96.179","B11-SW-202.38.96.179","h3c-s5130","H3C","接入交换机",1,"S5130-52S-EI","7.1.045","3109P05","554",55,29,"2026-10-07 09:53:22","2026-11-06 11:29:39","B11 楼"),
 ("202.38.96.182","Core-S7503-D0366-96.182","h3c-s7503","H3C","汇聚交换机",2,"LSQM1CTGS24QSFD0","7.1.070","7634P11","51",35,27,"2026-10-07 09:52:31","2026-11-06 11:29:39","D03-366"),
 ("202.38.96.185","B21-202.38.96.185","h3c-s5130","H3C","接入交换机",1,"S5130S-52ST-EI","7.1.070","6343P08","171",55,18,"2026-10-07 09:53:22","2026-11-06 11:29:39","B21 楼"),
 ("202.38.96.187","Core-S7503-TuShuGuan-187","h3c-s7503","H3C","汇聚交换机",2,"LSQM1CTGS24QSFD0","7.1.070","7634P11","174",65,27,"2026-10-07 09:53:13","2026-11-06 11:29:57","图书馆"),
 ("202.38.96.188","bras-202-38-96-188","huawei-me60","Huawei","BRAS 宽带接入服务器",1,"","8.220","","",9,4,"2026-10-07 10:23:09","2026-11-06 11:24:49","核心机房（推测）"),
]

HEADERS = ["序号","公网 IP","设备名称","设备型号","厂商","设备角色","采集层级","设备类型码","软件版本","Release","运行时长(周)","接口总数","在线接口数","首次发现","最后采集","位置线索(据命名推断)"]

wb = Workbook()
ws = wb.active
ws.title = "公网IP设备清单"

title_fill = PatternFill("solid", fgColor="1F4E78")
hdr_fill = PatternFill("solid", fgColor="2E75B6")
alt_fill = PatternFill("solid", fgColor="EAF1FB")
thin = Side(style="thin", color="BFBFBF")
border = Border(left=thin, right=thin, top=thin, bottom=thin)

ws.merge_cells(start_row=1, start_column=1, end_row=1, end_column=len(HEADERS))
c = ws.cell(row=1, column=1, value="USTC 校园网 — 拥有公网 IP 的固定网络设备清单（共 27 台，数据截至 2026-11-06 11:30）")
c.font = Font(bold=True, size=14, color="FFFFFF")
c.fill = title_fill
c.alignment = Alignment(horizontal="center", vertical="center")
ws.row_dimensions[1].height = 28

for j, h in enumerate(HEADERS, 1):
    c = ws.cell(row=2, column=j, value=h)
    c.font = Font(bold=True, color="FFFFFF", size=10)
    c.fill = hdr_fill
    c.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
    c.border = border
ws.row_dimensions[2].height = 32

for i, row in enumerate(ROWS, 3):
    vals = [i-2] + list(row)
    for j, v in enumerate(vals, 1):
        c = ws.cell(row=i, column=j, value=v)
        c.border = border
        c.font = Font(size=10)
        c.alignment = Alignment(horizontal="center" if j not in (3,4,6,16) else "left", vertical="center")
        if i % 2 == 0:
            c.fill = alt_fill

widths = [5,15,32,20,8,20,8,20,10,10,11,9,10,18,18,16]
for j, w in enumerate(widths, 1):
    ws.column_dimensions[get_column_letter(j)].width = w
ws.freeze_panes = "A3"

# ---- Sheet 2 : 统计汇总 ----
ws2 = wb.create_sheet("统计汇总")
ws2.column_dimensions["A"].width = 26
ws2.column_dimensions["B"].width = 12
ws2.column_dimensions["C"].width = 46

def block(r, title, pairs):
    c = ws2.cell(row=r, column=1, value=title)
    c.font = Font(bold=True, size=11, color="FFFFFF")
    c.fill = hdr_fill
    ws2.merge_cells(start_row=r, start_column=1, end_row=r, end_column=3)
    c.alignment = Alignment(horizontal="left", vertical="center")
    r += 1
    for k, v, note in pairs:
        ws2.cell(row=r, column=1, value=k).font = Font(size=10)
        ws2.cell(row=r, column=2, value=v).font = Font(size=10, bold=True)
        ws2.cell(row=r, column=3, value=note).font = Font(size=10, color="595959")
        for col in (1,2,3):
            ws2.cell(row=r, column=col).border = border
        r += 1
    return r + 1

r = 1
ws2.merge_cells(start_row=1, start_column=1, end_row=1, end_column=3)
c = ws2.cell(row=1, column=1, value="统计汇总")
c.font = Font(bold=True, size=14, color="FFFFFF")
c.fill = title_fill
c.alignment = Alignment(horizontal="center")
ws2.row_dimensions[1].height = 26
r = 3

r = block(r, "总体", [
    ("受管网络设备总数", 4593, "netdev.device_info 去重 device_ip"),
    ("其中公网 IP 设备", 27, "非 10/8、172.16/12、192.168/16、127/8、169.254/16、100.64/10"),
    ("占比", "0.59%", ""),
])

r = block(r, "按厂商", [
    ("H3C", 24, "含 S12504/S7503/S6520/S6800/S5560X/S5130/E528/WX5540X"),
    ("Huawei", 3, "S12708、CE6750H、ME60"),
])

r = block(r, "按设备角色", [
    ("核心交换机", 6, "S12504×4、S12708×1、S7503(核心角色)×1"),
    ("汇聚交换机", 13, "S7503×11、S6520×1、S6800×1"),
    ("核心/汇聚交换机", 1, "Huawei CE6750H"),
    ("汇聚/接入交换机", 1, "S5560X"),
    ("接入交换机", 4, "S5130×3、E528×1"),
    ("无线控制器 AC", 1, "WX5540X"),
    ("BRAS", 1, "ME60"),
])

r = block(r, "按公网网段", [
    ("202.38.96.0/24", 25, "核心/汇聚/接入设备集群"),
    ("202.38.95.0/24", 1, "CENI-HF_WX5540X 无线控制器"),
    ("202.38.90.0/24", 1, "h3c-e528 接入交换机"),
])

r = block(r, "按采集层级(device_layer)", [
    ("1", 12, "核心层"),
    ("2", 11, "汇聚层"),
    ("3", 3, "汇聚/接入"),
    ("4", 1, "接入层"),
])

r = block(r, "数据质量提示", [
    ("同名多 IP", "存在", "Core-GX-S12504-96.108 同时以 202.38.96.108 / 10.20.24.254 / 10.20.4.6 被采集"),
    ("接口数据缺失", "1 台", "202.38.96.144 (华为 CE6750H) 无接口采集记录"),
    ("层级标注不一致", "部分", "如 B03/B11/B21 接入交换机被标为 layer=1，建议以型号判断角色"),
])

# ---- CSV ----
csv_path = os.path.join(OUT, "公网IP固定校园设备清单.csv")
with open(csv_path, "w", newline="", encoding="utf-8-sig") as f:
    w = csv.writer(f)
    w.writerow(HEADERS)
    for i, row in enumerate(ROWS, 1):
        w.writerow([i] + list(row))

xlsx_path = os.path.join(OUT, "公网IP固定校园设备清单.xlsx")
wb.save(xlsx_path)
print("OK", xlsx_path, csv_path, len(ROWS))