"""生成 data/_wlt_accounts.tsv：每个公网地址在 wlt_maps 里绑过几个账号。

为什么需要：`静态-绑定` 的判据原来是「wlt_maps 有效绑定：某人，自某日」，那是取
最新一条记录。但固定工位上的共用机（实验室机器、教室终端）会被很多人先后登录，
取最新一条等于随机挑一个人，报告里拿它去定人就会指错。

实测 222.195.91.152：MAC 一个月单值、端口固定，但 16 个账号轮流登录。
全表有 900 多个地址是这种情况。

输出：每行 `IP<TAB>账号数<TAB>绑定记录数`
"""
from __future__ import annotations

import sys
from pathlib import Path

import pymysql

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

import config

DATA = BASE / "data"


def main() -> None:
    conn = pymysql.connect(
        host=config.DB_HOST, port=config.DB_PORT, user=config.DB_USER,
        password=config.DB_PASS, database=config.DB_NAME,
        charset="utf8mb4", connect_timeout=10,
    )
    try:
        with conn.cursor() as cur:
            cur.execute("""SELECT ip, count(DISTINCT username) AS u, count(*) AS n,
                                  max(last_update) AS last_use
                           FROM wlt_maps WHERE ip <> '' GROUP BY ip""")
            rows = cur.fetchall()
    finally:
        conn.close()

    out = DATA / "_wlt_accounts.tsv"
    lines = []
    for ip, u, n, last in sorted(rows):
        lines.append(f"{ip}\t{u}\t{n}\t{str(last)[:19] if last else ''}")
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    multi = sum(1 for _ip, u, _n, _l in rows if int(u) >= 3)
    print(f"{out}  {len(rows)} 个地址，其中 ≥3 个账号的 {multi} 个")


if __name__ == "__main__":
    main()