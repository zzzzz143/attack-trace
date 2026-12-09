"""生成 data/_mac_counts.tsv：每个公网地址在 ARP 表里出现过几个不同的 MAC。

用来判断一个地址到底是「一台固定的机器」还是「地址在轮换」：
  - 1 个 MAC 且长期不变  -> 固定设备
  - 多个 MAC             -> 先后插过不同设备，地址在轮换
审核分类时，第 1 类（动态）里出现单 MAC 单账号、第 2 类（静态）里出现多 MAC，
都是需要人工复核的信号。

输出：每行 `IP<TAB>MAC 数`
"""
from __future__ import annotations

import csv
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

import config

DATA = BASE / "data"
CHUNK = 250


def ch(sql: str, port: int = 18002, t: int = 400) -> str:
    url = "http://127.0.0.1:%d/?%s" % (port, urllib.parse.urlencode(
        {"user": config.CH2_USER, "password": config.CH2_PASS, "max_execution_time": str(t)}))
    try:
        return urllib.request.urlopen(
            urllib.request.Request(url, data=sql.encode()), timeout=t + 60
        ).read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return "ERR %s %s" % (exc.code, exc.read().decode("utf-8", "replace")[:200])


def main() -> None:
    with open(DATA / "公网IP_类型判定_终版.csv", encoding="utf-8-sig") as fh:
        ips = [(r.get("公网 IP") or "").strip() for r in csv.DictReader(fh)]
    ips = [x for x in ips if x]
    got: dict[str, int] = {}
    for i in range(0, len(ips), CHUNK):
        chunk = ips[i:i + CHUNK]
        lst = ",".join(f"'{x}'" for x in chunk)
        r = ch(f"SELECT key, uniqExact(value) FROM netdev.arp_table WHERE path='mac' "
               f"AND collection_time >= '2026-10-01' AND key IN ({lst}) GROUP BY key FORMAT TSV")
        if r.startswith("ERR"):
            raise SystemExit(r)
        for line in r.strip().splitlines():
            k, n = line.split("\t")
            got[k] = int(n)
        if (i // CHUNK) % 10 == 0:
            print(f"  {i + len(chunk)}/{len(ips)}", flush=True)

    out = DATA / "_mac_counts.tsv"
    out.write_text("\n".join(f"{ip}\t{got.get(ip, 0)}" for ip in ips) + "\n", encoding="utf-8")
    print(f"{out}  {len(ips)} 个地址，有 MAC 的 {sum(1 for v in got.values() if v)} 个")


if __name__ == "__main__":
    main()