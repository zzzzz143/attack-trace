"""重建八类分类需要的两张 NAT 表。

  data/_nat_egress.tsv   边界出口地址 → (内网源数, 会话数)
  data/_iwan_nat.tsv     第一层 NAT 池地址 → (内网源数, 会话数)

口径（这两个文件丢了会直接让第 4/5/6 类全空，务必注意）：

* _nat_egress.tsv 只收 config 里声明的**边界出口段**（NAT_EGRESS_CIDRS 去掉中间池），
  即 218.22.21.0/24、218.104.71.166、202.141.176.10、210.45.118.0/24。
  不能对 nat_logs 直接 GROUP BY nat_address —— 那样全校 500 多个地址都会变成"边界出口"。
* _iwan_nat.tsv 收 iwan_flow 的 nat_ip（0.0.0.0 除外），这就是"第一层产物"。

一天 nat_logs 约 9 亿行，四天一次聚合会超时，所以按天扫再本地合并。
内网源数取每天的最大值（按天相加会翻倍，四天精确去重又太重），会话数按天相加。

用法：python tools/build_nat_tables.py [起 止]，默认 2026-11-02 ~ 2026-11-05。
"""
from __future__ import annotations

import collections
import datetime as dt
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

import config

DATA = BASE / "data"

# config.NAT_EGRESS_CIDRS 去掉 NAT_MIDDLE_CIDRS（222.195.81/24、211.86.159/24 属第 6 类）
EGRESS_FILTER = (
    "(nat_address >= toIPv4('218.22.21.0') AND nat_address < toIPv4('218.22.22.0') "
    " OR nat_address = toIPv4('218.104.71.166') "
    " OR nat_address = toIPv4('202.141.176.10') "
    " OR nat_address >= toIPv4('210.45.118.0') AND nat_address < toIPv4('210.45.119.0'))"
)


def ch(sql: str, timeout: int = 600) -> str:
    url = "http://127.0.0.1:18001/?%s" % urllib.parse.urlencode(
        {"user": config.CH_USER, "password": config.CH_EXPORT_PASS, "max_execution_time": str(timeout)})
    try:
        return urllib.request.urlopen(
            urllib.request.Request(url, data=sql.encode()), timeout=timeout + 60
        ).read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        print("  HTTP", exc.code, exc.read().decode("utf-8", "replace")[:200])
        return ""


def collect(template: str, days: list[str]) -> dict[str, list[int]]:
    agg: dict[str, list[int]] = collections.defaultdict(lambda: [0, 0])
    for d in days:
        for line in ch(template.format(d=d)).strip().splitlines():
            parts = line.split("\t")
            if len(parts) != 3:
                continue
            ip, srcs, rows = parts[0], int(parts[1]), int(parts[2])
            agg[ip][0] = max(agg[ip][0], srcs)   # 按天取最大，接近真实去重数
            agg[ip][1] += rows                   # 会话数按天相加
    return agg


def write(path: Path, agg: dict[str, list[int]]) -> None:
    path.write_text("\n".join(f"{ip}\t{s}\t{r}" for ip, (s, r) in sorted(agg.items())) + "\n",
                    encoding="utf-8")
    print(f"{path.name}: {len(agg)} 个地址")


def main() -> None:
    start = sys.argv[1] if len(sys.argv) > 1 else "2026-11-02"
    end = sys.argv[2] if len(sys.argv) > 2 else "2026-11-05"
    d0, d1 = dt.date.fromisoformat(start), dt.date.fromisoformat(end)
    days = [(d0 + dt.timedelta(days=i)).isoformat() for i in range((d1 - d0).days + 1)]

    write(DATA / "_nat_egress.tsv", collect(
        "SELECT toString(nat_address) AS ip, uniq(toString(source_address)) AS srcs, "
        "count() AS rows FROM logs_db.nat_logs "
        "WHERE timestamp >= '{d} 00:00:00' AND timestamp < toDate('{d}') + 1 "
        f"AND {EGRESS_FILTER} GROUP BY ip FORMAT TSV", days))

    write(DATA / "_iwan_nat.tsv", collect(
        "SELECT toString(nat_ip) AS ip, uniq(toString(src_ip)) AS srcs, count() AS rows "
        "FROM logs_db.iwan_flow "
        "WHERE start_time >= '{d} 00:00:00' AND start_time < toDate('{d}') + 1 "
        "AND nat_ip != toIPv4('0.0.0.0') GROUP BY ip FORMAT TSV", days))


if __name__ == "__main__":
    main()