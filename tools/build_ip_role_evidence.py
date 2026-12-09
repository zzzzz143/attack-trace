"""Build the dated role evidence used by alert grouping from completed IP audits."""

import argparse
import csv
import hashlib
import ipaddress
import json
import re
from collections import defaultdict
from pathlib import Path

DATE = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}")


def rows(path):
    with path.open(encoding="utf-8-sig", newline="") as file:
        return list(csv.DictReader(file))


def intervals(text):
    for item in text.split(" | "):
        times=DATE.findall(item)
        if times:
            yield item,times[0],times[-1]


def build(seven, month, stable, iwan, legacy_iwan_end, month_end):
    data=defaultdict(lambda:defaultdict(list))
    with iwan.open(encoding="utf-8-sig") as file:
        old_peers={ip:int(peers) for ip,peers,_ in (line.strip().split("\t") for line in file if line.strip())}

    def include(ip,role,start,end,source):
        address=str(ipaddress.IPv4Address(ip))
        if DATE.fullmatch(start) and DATE.fullmatch(end) and start<=end:
            data[address][role].append([start,end,source])

    for row in rows(seven):
        ip=row["IP"]
        for description,start,end in intervals(row["证据观察区间"]):
            if description.startswith("边界 NAT 改写结果") and int(row["边界改写单日最多源地址数"] or 0)>1:
                include(ip,"shared",start,end,"原始七天：边界多源转换")
            if description.startswith("iWAN 改写产物") and old_peers.get(ip,0)>1:
                include(ip,"shared",start,min(end,legacy_iwan_end),"原始 iWAN 出口汇总及七天复查")
            if description.startswith("设备纳管") and row["原类别编号"]=="3":
                include(ip,"stable",start,end,"原始七天：纳管设备")
    for row in rows(month):
        ip=row["IP"]
        for description,start,end in intervals(row["新增23天逐来源证据"]):
            if description.startswith(("非原有出口的边界改写结果","既有出口抽查","边界输出跨分片专项","iWAN 改写产物")):
                check=re.search(r"最多约 ([\d,]+) 个源地址",description)
                if check and int(check[1].replace(",",""))>1:
                    include(ip,"shared",start,end,"30 天复核：多源转换")
            if description.startswith("设备纳管") and row["原类别编号"]=="3":
                include(ip,"stable",start,end,"30 天复核：纳管设备")
            if (description.startswith("有效固定 IP 标记") and row["原类别编号"]=="2"
                    and row["30天核验状态"]=="实证吻合"):
                include(ip,"stable",start,month_end,"30 天复核：月末有效固定分配")
    for row in rows(stable):
        if row["反向核验结果"]=="高置信稳定占用":
            include(row["公网 IP"],"stable",row["首次 ARP 观测"][:19],row["最后 ARP 观测"][:19],
                    "反向核验：跨月单一设备轨迹")
    return {"version":1,"source_sha256":{p.name:hashlib.sha256(p.read_bytes()).hexdigest()
                                         for p in (seven,month,stable,iwan)},"addresses":data}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seven",type=Path,required=True)
    parser.add_argument("--month",type=Path,required=True)
    parser.add_argument("--stable",type=Path,required=True)
    parser.add_argument("--iwan",type=Path,required=True)
    parser.add_argument("--legacy-iwan-end",required=True,help="旧 iWAN 出口汇总的末时刻")
    parser.add_argument("--month-end",required=True,help="月度复核的最后纳入时刻")
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    result=build(args.seven,args.month,args.stable,args.iwan,args.legacy_iwan_end,args.month_end)
    tmp=args.output.with_suffix(".tmp")
    tmp.write_text(json.dumps(result,ensure_ascii=False,separators=(",",":")),encoding="utf-8")
    tmp.replace(args.output)
    print("shared",sum("shared" in v for v in result["addresses"].values()))
    print("stable",sum("stable" in v for v in result["addresses"].values()))


if __name__=="__main__":
    main()
