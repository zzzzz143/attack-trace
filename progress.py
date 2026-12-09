"""跑批进度：一眼看清「跑到哪了、还剩多久、有没有出问题」。

长跑的时候不要靠翻日志判断进度——日志是滚动输出的，看不出总量和速率。
这个脚本只读状态库和报告目录，随时可以跑，不影响正在进行的跑批。

    python progress.py                # 默认看今天跑的那一天
    python progress.py --date 2026-11-02
    python progress.py --watch 30     # 每 30 秒刷新一次，Ctrl+C 退出
"""
from __future__ import annotations

import argparse
import sqlite3
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path

import config


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(config.STATE_DB)
    conn.row_factory = sqlite3.Row
    return conn


def snapshot(conn: sqlite3.Connection, alert_date: str | None) -> dict:
    where = "WHERE alert_date = ?" if alert_date else ""
    args = (alert_date,) if alert_date else ()
    row = conn.execute(
        f"""SELECT
              count(*) AS total,
              sum(CASE WHEN state = 'done' THEN 1 ELSE 0 END) AS done,
              sum(CASE WHEN state = 'pending' THEN 1 ELSE 0 END) AS pending,
              sum(CASE WHEN state = 'running' THEN 1 ELSE 0 END) AS running,
              sum(CASE WHEN state = 'needs_human' THEN 1 ELSE 0 END) AS human,
              sum(CASE WHEN state = 'pending' AND attempts > 0 THEN 1 ELSE 0 END) AS retried,
              sum(CASE WHEN state = 'pending' AND last_error IS NOT NULL AND last_error != ''
                       THEN 1 ELSE 0 END) AS errored
           FROM daily_events {where}""",
        args,
    ).fetchone()

    # 最近 10 分钟完成多少条 → 估算剩余时间。用 processed_at 而不是进程启动时间，
    # 这样中断重跑后速率依然是准的。
    recent = conn.execute(
        f"""SELECT count(*) AS c FROM daily_events {where + ' AND' if where else 'WHERE'}
              processed_at >= ?""",
        args + (datetime.now().strftime("%Y-%m-%d %H:%M:%S"),),
    ).fetchone()
    return dict(row) | {"recent_10min": recent["c"] or 0}


def recent_throughput(conn: sqlite3.Connection, alert_date: str | None, minutes: int = 10) -> float:
    """过去 N 分钟平均每分钟完成多少条。

    分母用"第一条完成到现在"的真实跨度，而不是固定的 N 分钟：
    跑批刚开始或中间停过一会儿，用固定分母会把速率算低，剩余时间估得离谱。
    """
    where = "AND alert_date = ?" if alert_date else ""
    args = (alert_date,) if alert_date else ()
    since = (datetime.now() - timedelta(minutes=minutes)).strftime("%Y-%m-%d %H:%M:%S")
    row = conn.execute(
        f"""SELECT count(*) AS c, min(processed_at) AS first, max(processed_at) AS last
            FROM daily_events WHERE processed_at >= ? {where}""",
        (since,) + args,
    ).fetchone()
    count = row["c"] or 0
    if not count or not row["first"]:
        return 0.0
    try:
        first = datetime.strptime(row["first"][:19], "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return count / minutes
    span_min = max((datetime.now() - first).total_seconds() / 60.0, 1.0)
    return count / span_min


def report_stats(report_dir: str | None = None) -> tuple[int, int, int]:
    """(报告数, 图片数, 有版式告警的报告数)"""
    d = Path(report_dir or config.REPORT_DIR)
    if not d.is_dir():
        return 0, 0, 0
    mds = list(d.rglob("*.md"))
    pngs = list(d.rglob("*.png"))
    bad = 0
    for p in mds:
        try:
            if "版式自查" in p.read_text(encoding="utf-8", errors="ignore"):
                bad += 1
        except OSError:
            continue
    return len(mds), len(pngs), bad


def render(conn: sqlite3.Connection, alert_date: str | None,
           report_dir: str | None = None) -> str:
    s = snapshot(conn, alert_date)
    total = s["total"] or 0
    done = s["done"] or 0
    pending = s["pending"] or 0
    rate = recent_throughput(conn, alert_date)

    lines = []
    head = f"日期 {alert_date}" if alert_date else "全部日期"
    lines.append(f"=== {head} ===")
    if total:
        lines.append(f"  进度   {done:,}/{total:,}  ({done / total * 100:.1f}%)")
    else:
        lines.append("  进度   状态库里没有事件（还没跑过？）")
    lines.append(f"  ├ 待处理 {pending:,}  |  进行中 {s['running'] or 0}  |  转人工 {s['human'] or 0}")
    lines.append(f"  └ 失败过 {s['errored'] or 0} 条（已退回队列，重跑会再试）")

    if rate > 0:
        eta_min = pending / rate
        if eta_min < 90:
            eta = f"{eta_min:.0f} 分钟"
        else:
            eta = f"{eta_min / 60:.1f} 小时"
        lines.append(f"  速率   {rate:.1f} 条/分钟 → 剩余约 {eta}")
    elif pending:
        lines.append("  速率   最近 10 分钟没有完成记录（没在跑？或卡住了）")

    mds, pngs, bad = report_stats(report_dir)
    lines.append(f"  产物   报告 {mds:,} 份 / 溯源图 {pngs:,} 张")
    if report_dir:
        lines.append(f"         （目录 {report_dir}）")
    if bad:
        lines.append(f"  [!]    {bad} 份报告有版式自查告警（grep '版式自查' 定位）")

    # 最近完成的几条，让人确认真的在产出内容
    rows = conn.execute(
        """SELECT src_ip, dst_ip, analysis_kind, report_path FROM daily_events
           WHERE state = 'done' AND report_path IS NOT NULL AND report_path != ''
           ORDER BY processed_at DESC LIMIT 3"""
    ).fetchall()
    if rows:
        lines.append("  最近完成：")
        for r in rows:
            name = Path(r["report_path"]).name
            lines.append(f"    [{r['analysis_kind'] or '-':<9}] {r['src_ip']} → {r['dst_ip']}  {name[:56]}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="跑批进度")
    parser.add_argument("--date", help="告警日期；不给则统计全部")
    parser.add_argument("--watch", type=int, metavar="秒", help="循环刷新")
    parser.add_argument("--dir", metavar="目录", help="报告目录（默认 behavior_report）")
    args = parser.parse_args(argv)

    if not args.watch:
        conn = _connect()
        print(render(conn, args.date, args.dir))
        conn.close()
        return 0

    try:
        while True:
            conn = _connect()
            text = render(conn, args.date, args.dir)
            conn.close()
            sys.stdout.write("\033[2J\033[H")  # 清屏，原地刷新
            print(f"{text}\n\n（每 {args.watch}s 刷新，Ctrl+C 退出）")
            sys.stdout.flush()
            time.sleep(max(args.watch, 5))
    except KeyboardInterrupt:
        print("\n已停止刷新（跑批不受影响）")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())