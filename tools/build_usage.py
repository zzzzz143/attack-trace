"""按天扫 NetFlow，生成八类分类要用的"使用证据"表 data/_usage.tsv。

为什么需要它：`classify_8.py` 里第 8 类的定义是"地址存在但窗口内没有任何使用"。
"没有使用"必须拿流量证据判，不能拿"认证库里查不到账号"代替——服务器、哑终端
本来就不做 802.1x 认证，但它们可能每天跑几百万条会话。曾经因为没有账号就把
202.38.88.20（窗口内 389 万条会话）判成"未观测到使用"，是错的。

用法：
    python tools/build_usage.py [起始日 结束日]
默认 2026-11-02 ~ 2026-11-08（七天，尽量长，减少"其实偶尔在用"被误判成"未使用"）。

输出格式：每行 `IP<TAB>会话数`，按地址排序。
"""
from __future__ import annotations

import collections
import datetime as dt
import sys
import urllib.parse
import urllib.request
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

import config

DATA = BASE / "data"

# flow_logs_local 只按 device_id + start_time 排序，按 src_ip 过滤会全表扫；
# 按天扫一次再做本地汇总，一天约 2 秒。
CAMPUS_PREFIXES = ("114.214", "202.38", "202.141", "210.45", "211.86", "222.195",
                   "218.22", "218.104")


def ch(sql: str, port: int = 18001, timeout: int = 600) -> str:
    url = "http://127.0.0.1:%d/?%s" % (port, urllib.parse.urlencode(
        {"user": config.CH_USER, "password": config.CH_EXPORT_PASS, "max_execution_time": str(timeout)}))
    return urllib.request.urlopen(
        urllib.request.Request(url, data=sql.encode()), timeout=timeout + 60
    ).read().decode("utf-8", "replace")


def scan_day(day: str) -> list[str]:
    conds = []
    for pfx in CAMPUS_PREFIXES:
        a, b = pfx.split(".")
        conds.append(
            f"(source_ip >= toIPv4('{a}.{b}.0.0') AND source_ip < toIPv4('{a}.{int(b) + 1}.0.0'))")
    sql = (f"SELECT toString(source_ip) AS ip, count() AS n "
           f"FROM logs_db.flow_logs_local "
           f"WHERE start_time >= '{day} 00:00:00' AND start_time < toDate('{day}') + 1 "
           f"AND ({' OR '.join(conds)}) GROUP BY ip FORMAT TSV")
    return [ln for ln in ch(sql).strip().splitlines() if ln]


def main() -> None:
    start = sys.argv[1] if len(sys.argv) > 1 else "2026-11-02"
    end = sys.argv[2] if len(sys.argv) > 2 else "2026-11-08"
    d0 = dt.date.fromisoformat(start)
    d1 = dt.date.fromisoformat(end)

    agg: collections.Counter[str] = collections.Counter()
    day = d0
    while day <= d1:
        for line in scan_day(day.isoformat()):
            ip, n = line.split("\t")
            agg[ip] += int(n)
        print(f"{day} 累计 {len(agg)} 个地址")
        day += dt.timedelta(days=1)

    out = DATA / "_usage.tsv"
    out.write_text("\n".join(f"{ip}\t{n}" for ip, n in sorted(agg.items())) + "\n",
                   encoding="utf-8")
    print(f"写入 {out}（{len(agg)} 个地址，{start} ~ {end}）")


if __name__ == "__main__":
    main()