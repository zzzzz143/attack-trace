"""审计出向报告里的「安全告警」：它们到底是不是这个账号干的。

背景：出向报告的告警是按 (公网出口, NAT 端口) 过滤的，但 `nat_ports` 是**整个窗口
聚合**出来的端口集合。端口会回收再分配，于是「凌晨用过的端口号」会撞上「傍晚别人的
流量」，把别人的攻击算到这个账号头上。

这个脚本不看报告正文，直接重算两遍：

  A_old  报告现在用的规则：(公网IP, 端口∈整窗端口集) + 时间在窗口内
  A_new  时间对齐的规则：该 (公网IP, 端口, 目的IP, 目的端口) 的那条流，
         在告警时刻**正在使用中**（start_time ≤ 告警时刻 ≤ end_time）

两者差集就是被误算进来的告警。

用法：
    python audit_alerts.py                    # 扫所有目录
    python audit_alerts.py --dir trial_1102   # 只扫某个目录
    python audit_alerts.py --out 告警审计.md   # 结果写到文件
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any
from datetime import datetime, timedelta

import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
import utils

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

SLACK = 5  # 秒。流记录与告警的时间允差，和主流程的贴身窗口一致


def _visible(paths):
    return [p for p in paths if not any(part.startswith("_") for part in p.parts)]


def _ports_of(ev: dict[str, Any]) -> dict[str, set[int]]:
    out: dict[str, set[int]] = {}
    for ip, ps in (ev.get("nat_ports") or {}).items():
        out[str(ip)] = {int(p) for p in ps if str(p).isdigit()}
    return out


def _flows(cgnat_ips: list[str], t0: str, t1: str,
           ports: set[int] | None = None) -> list[dict[str, Any]]:
    """该账号在这个窗口里的 NAT 映射（带起止时间）。

    给了 ports 就只取这些端口——报告里没出现的端口不影响判定，
    全量拉取反而容易撞上 LIMIT 截断，把"有映射"误判成"没有"。
    """
    ips = ",".join(f"toIPv4('{utils.check_ip(i)}')" for i in cgnat_ips)
    if not ips:
        return []
    port_sql = ""
    if ports:
        port_sql = f" AND nat_port IN ({','.join(str(p) for p in sorted(ports))})"
    rows = utils.ch_soft(
        f"""
        SELECT toString(nat_ip), nat_port, toString(dest_ip), dest_port,
               toString(start_time), toString(end_time)
        FROM logs_db.iwan_flow
        WHERE start_time BETWEEN '{t0}' AND '{t1}' AND src_ip IN ({ips}){port_sql}
        ORDER BY start_time
        LIMIT 500000
        FORMAT TSV
        """
    )
    out = []
    for r in rows:
        if len(r) < 6:
            continue
        out.append({
            "nat_ip": r[0], "nat_port": int(r[1]), "dst": r[2],
            "dport": int(r[3]), "start": r[4], "end": r[5],
        })
    return out


def _alerts(pubs: dict[str, set[int]], t0: str, t1: str) -> list[dict[str, Any]]:
    """A_old：报告现在用的规则挑出来的告警。"""
    conds = []
    for ip, ports in pubs.items():
        if not ports:
            continue
        plist = ",".join(str(p) for p in sorted(ports))
        conds.append(f"(toString(SrcIPAddr) = '{utils.check_ip(ip)}' AND SrcPort IN ({plist}))")
    if not conds:
        return []
    rows = utils.ch_soft(
        f"""
        SELECT toString(timestamp), toString(SrcIPAddr), SrcPort, toString(DstIPAddr),
               DstPort, AttackName
        FROM logs_db.huawei_ips_logs
        WHERE timestamp BETWEEN '{t0}' AND '{t1}' AND ({" OR ".join(conds)})
        LIMIT 100000
        FORMAT TSV
        """
    )
    return [
        {"ts": r[0], "src": r[1], "port": int(r[2]), "dst": r[3],
         "dport": int(r[4]), "attack": r[5]}
        for r in rows if len(r) >= 6
    ]


def _covered(alert: dict[str, Any], flows: list[dict[str, Any]]) -> bool:
    """告警时刻，这条 (出口IP, 端口, 目的) 的映射是否真的在用。"""
    try:
        t = datetime.strptime(alert["ts"], "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return False
    for f in flows:
        if (f["nat_ip"] != alert["src"] or f["nat_port"] != alert["port"]
                or f["dst"] != alert["dst"] or f["dport"] != alert["dport"]):
            continue
        try:
            s = datetime.strptime(f["start"], "%Y-%m-%d %H:%M:%S")
            e = datetime.strptime(f["end"], "%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
        if s - timedelta(seconds=SLACK) <= t <= e + timedelta(seconds=SLACK):
            return True
    return False



def _owner_at(alerts, cgnat, t0, t1):
    """对每条告警，查那一刻这个 (出口, 端口) 到底是谁在用。"""
    seen = set()
    for a in alerts:
        seen.add((a["src"], a["port"]))
    if not seen:
        return {}
    by_ip = {}
    for ip, port in seen:
        by_ip.setdefault(ip, []).append(port)
    conds = []
    for ip, ps in by_ip.items():
        plist = ",".join(str(p) for p in sorted(set(ps)))
        conds.append(f"(toString(nat_ip) = '{utils.check_ip(ip)}' AND nat_port IN ({plist}))")
    rows = utils.ch_soft(
        f"""
        SELECT toString(nat_ip), nat_port, toString(src_ip), toString(start_time), toString(end_time)
        FROM logs_db.iwan_flow
        WHERE start_time BETWEEN '{t0}' AND '{t1}' AND ({" OR ".join(conds)})
        LIMIT 200000
        FORMAT TSV
        """
    )
    index = {}
    for r in rows:
        if len(r) < 5:
            continue
        index.setdefault((r[0], int(r[1])), []).append((r[2], r[3], r[4]))
    mine = set(cgnat)
    out = {}
    for a in alerts:
        key = f"{a['ts']}|{a['src']}|{a['port']}|{a['dst']}|{a['dport']}"
        try:
            t = datetime.strptime(a["ts"], "%Y-%m-%d %H:%M:%S")
        except ValueError:
            out[key] = "无人"
            continue
        who = set()
        for src, s1, e1 in index.get((a["src"], a["port"]), []):
            try:
                ss = datetime.strptime(s1, "%Y-%m-%d %H:%M:%S")
                ee = datetime.strptime(e1, "%Y-%m-%d %H:%M:%S")
            except ValueError:
                continue
            if ss - timedelta(seconds=SLACK) <= t <= ee + timedelta(seconds=SLACK):
                who.add(src)
        out[key] = "无人" if not who else ("别人" if who - mine else "本人")
    return out

def audit_one(side: Path) -> dict[str, Any] | None:
    try:
        ev = json.loads(side.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None
    if ev.get("kind") != "outbound":
        return None
    cgnat = [str(i) for i in (ev.get("cgnat_ips") or [])]
    ports = _ports_of(ev)
    if not cgnat or not ports:
        return None  # 直连地址，走的是 IP 匹配，不存在端口串号

    t0, t1 = (ev.get("window") or ["", ""])[:2]
    direct = {str(i) for i in (ev.get("static_ips") or [])}
    _p = {int(a["src_port"]) for a in (ev.get("alerts_detail") or []) if str(a.get("src_port", "")).isdigit()}
    # 取映射要覆盖报告认领的**全部**出口地址，不只是 cgnat_ips：
    # 有些账号既有 CGNAT 地址又有固定公网地址（static_ips），后者的映射行
    # src_ip 就是它自己，按 cgnat_ips 取会一条都取不到，全判成"查无"。
    flows = _flows(sorted({*cgnat, *map(str, ports)}), t0, t1, _p or None)
    # 优先核报告**自己声称**的告警（新版证据里有 alerts_detail）；
    # 早期报告没有这个字段，只能按旧规则重算一遍作为对照。
    detail = ev.get("alerts_detail")
    if detail is not None:
        alerts = [
            {"ts": a["time"], "src": str(a["src_ip"]), "port": int(a["src_port"]),
             "dst": str(a["dst_ip"]), "dport": int(a["dst_port"]), "attack": a["attack"]}
            for a in detail
        ]
    else:
        alerts = _alerts(ports, t0, t1)
    # 只审计来自 CGNAT 出口地址的告警；直连地址（static_ips）是按 IP 精确匹配的，
    # 流表里没有它的映射行，拿端口规则去查必然"查无"——那不是错，是不适用。
    egress = {ip for ip in ports if ip not in direct}
    bad = [a for a in alerts if a["src"] in egress and not _covered(a, flows)]
    owners = _owner_at(bad, cgnat, t0, t1)
    verdict = {"别人": 0, "无人": 0, "本人": 0}
    for a in bad:
        key = f"{a['ts']}|{a['src']}|{a['port']}|{a['dst']}|{a['dport']}"
        v = owners.get(key, "无人")
        verdict[v] = verdict.get(v, 0) + 1

    by_attack: dict[str, int] = {}
    for a in bad:
        by_attack[a["attack"]] = by_attack.get(a["attack"], 0) + 1

    return {
        "report": side.name.replace(".md.json", ""),
        "subject": ev.get("subject"),
        "window": [t0, t1],
        "source": "报告证据" if detail is not None else "旧规则重算",
        "alerts_old": len(alerts),
        "alerts_new": len(alerts) - len(bad),
        "alerts_bad": len(bad),
        "bad_other": verdict["别人"],
        "bad_nobody": verdict["无人"],
        "bad_attacks": dict(sorted(by_attack.items(), key=lambda kv: -kv[1])[:5]),
        "examples": [
            f"{a['ts']} {a['src']}:{a['port']} → {a['dst']}:{a['dport']} {a['attack'][:40]}"
            for a in bad[:3]
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="审计出向报告的告警归属")
    parser.add_argument("--dir", action="append", help="报告目录，可重复")
    parser.add_argument("--out", help="把结果写成 Markdown")
    args = parser.parse_args(argv)

    dirs = args.dir or ["behavior_report", "trial_1102", "trial_out"]
    sides = []
    for d in dirs:
        root = Path(d)
        if root.is_dir():
            sides.extend(_visible(sorted(root.rglob("*.md.json"))))

    rows = []
    for side in sides:
        r = audit_one(side)
        if r:
            rows.append(r)

    rows.sort(key=lambda r: -r["alerts_bad"])
    total_old = sum(r["alerts_old"] for r in rows)
    total_bad = sum(r["alerts_bad"] for r in rows)
    dirty = [r for r in rows if r["alerts_bad"]]
    clean = [r for r in rows if not r["alerts_bad"]]

    print(f"审计了 {len(rows)} 份涉及 NAT 的出向报告（直连地址的报告不参与）")
    print(f"  报告里的告警（旧规则）：{total_old} 条")
    print(f"  时间对齐后仍成立：     {total_old - total_bad} 条")
    total_other = sum(r.get("bad_other", 0) for r in rows)
    total_nobody = sum(r.get("bad_nobody", 0) for r in rows)
    print(f"  归属不成立：           {total_bad} 条")
    print(f"    ├ 那一刻是**别人**在用（确凿串号）：{total_other} 条")
    print(f"    └ 那一刻查不到流记录（无法确认）：  {total_nobody} 条")
    print(f"  有串号的报告：{len(dirty)} 份 / 干净的：{len(clean)} 份")
    if dirty:
        print("\n问题最严重的 10 份：")
        for r in dirty[:10]:
            print(f"  {r['subject']:<24} 告警 {r['alerts_old']:>5} 条，"
                  f"不成立 {r['alerts_bad']:>5}（别人 {r.get('bad_other',0)} / 查无 {r.get('bad_nobody',0)}）")
            for e in r["examples"][:1]:
                print(f"      例：{e}")

    if args.out:
        lines = ["# 出向报告告警归属审计", "",
                 f"- 涉及 NAT 的报告：{len(rows)} 份",
                 f"- 报告声称的告警：{total_old} 条",
                 f"- 时间对齐后仍成立：{total_old - total_bad} 条",
                 f"- **归属不成立：{total_bad} 条**",
                 f"  - 确凿串号（那一刻是别人在用）：{total_other} 条",
                 f"  - 查无流记录（无法确认）：{total_nobody} 条",
                 f"- 受影响报告：{len(dirty)} 份", "",
                 "| 账号 | 告警数 | 不成立 | 窗口 | 典型误归告警 |",
                 "| :--- | ---: | ---: | :--- | :--- |"]
        for r in dirty:
            ex = r["examples"][0].replace("|", "/") if r["examples"] else ""
            lines.append(f"| `{r['subject']}` | {r['alerts_old']} | {r['alerts_bad']} | "
                         f"{r['window'][0]} ~ {r['window'][1]} | {ex} |")
        Path(args.out).write_text("\n".join(lines), encoding="utf-8")
        print(f"\n明细已写入 {args.out}")
    return 1 if dirty else 0


if __name__ == "__main__":
    raise SystemExit(main())