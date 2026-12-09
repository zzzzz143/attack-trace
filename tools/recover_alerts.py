"""Replay a legacy day's alerts and restore only report omissions that can be verified."""

from __future__ import annotations

import argparse
import gzip
import json
import re
import sqlite3
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if ROOT.name == "tools":
    ROOT = ROOT.parent
sys.path.insert(0, str(ROOT))

import alert_aggregation as agg
import config
import main_orchestrator as orchestrator
import utils


def read_raw(path, day):
    start = datetime.fromisoformat(day)
    end = start + timedelta(days=1, seconds=1)
    if path is None:
        return agg.fetch_alerts(str(start), str(end), utils.ch, orchestrator._benign_filter() or "1")
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        return [agg.from_row(json.loads(line)) for line in handle]


def locate_sidecar(value, by_name):
    if not value:
        return None
    name = re.split(r"[/\\]", str(value))[-1]
    options = by_name.get(name, ())
    return options[0] if len(options) == 1 else None


def report_index(report_root):
    scopes = {}
    names = defaultdict(list)
    outbound = defaultdict(list)
    inbound = defaultdict(list)
    cited = Counter()
    for side in report_root.rglob("*.md.json"):
        md = side.with_suffix("")
        if not md.is_file():
            continue
        try:
            data = json.loads(side.read_text(encoding="utf-8-sig"))
            a, b = [agg.time_text(x) for x in data.get("window", ())]
        except (OSError, ValueError, TypeError):
            continue
        if a>b:
            continue
        hits = agg.reported_alerts(md)
        cited |= hits
        names[md.name].append(md)
        scopes[md]=(a,b)
        kind=str(data.get("kind") or md.parent.name).lower()
        raw=data.get("raw_alerts") or []
        if kind=="outbound":
            ports = data.get("nat_ports") or {}
            ips = {str(data.get("probe_ip") or ""),*map(str,data.get("direct_ips") or ()),
                   *map(str,data.get("static_ips") or ()),*map(str,ports)}
            ips.update(str(r.get("src_ip") or "") for r in raw if isinstance(r,dict))
            for ip in ips-{""}:
                outbound[ip].append((a,b))
        if kind in {"inbound","lateral"}:
            actor = str(data.get("attacker_ip") or data.get("attacker") or "")
            victim = str(data.get("victim_ip") or data.get("subject") or "")
            pairs={(actor,victim)}
            pairs.update((str(r.get("src_ip") or ""),str(r.get("dst_ip") or "")) for r in raw if isinstance(r,dict))
            for pair in pairs:
                if all(pair):
                    inbound[pair].append((a,b))
    return scopes,names,outbound,inbound,cited


def legacy_link(row, records, names):
    found=locate_sidecar(row["report_path"],names)
    if found:
        return found
    anchor=re.search(r"由 ([\da-f]{12,40})",row["note"] or "")
    if not anchor:
        return None
    choices=[p for fp,p in records.items() if fp.startswith(anchor[1])]
    return locate_sidecar(choices[0]["report_path"],names) if len(choices)==1 else None


def create_plan(conn, day, listed, reports, raw):
    rows = {row["fingerprint"]:row for row in conn.execute("SELECT * FROM daily_events WHERE alert_date=?",(day,))}
    targets = {fp for fp in listed if fp in rows and rows[fp]["state"]=="done"
               and not conn.execute("SELECT 1 FROM legacy_event_archive WHERE fingerprint=?",(fp,)).fetchone()}
    matched = defaultdict(list)
    ties=set()
    for alert in raw:
        eligible=[key for key in agg.legacy_ids(day,alert) if key in rows]
        if len(eligible)>1:
            ties.update(eligible)
        if len(eligible)==1 and eligible[0] in targets:
            matched[eligible[0]].append(alert)
    scopes,names,outbound,inbound,cited=report_index(reports)
    candidates={}
    rejects=Counter()
    for fp in sorted(targets):
        row=rows[fp]
        hits=matched.get(fp) or []
        if fp in ties or not hits or (sum(x.count for x in hits),min(x.time for x in hits),max(x.time for x in hits)) != (
                  row["event_count"],row["first_seen"],row["last_seen"]):
            rejects["原始条数或首尾无法对账"]+=1
            continue
        linked=legacy_link(row,rows,names)
        scope=scopes.get(linked)
        if not scope:
            rejects["旧报告的声明窗口无法核实"]+=1
            continue
        lost=[]
        retained=[]
        for raw_alert in hits:
            other = (outbound.get(raw_alert.src_ip,()) if row["direction"]=="OUTBOUND"
                     else inbound.get((raw_alert.src_ip,raw_alert.dst_ip),()))
            if scope[0]<=raw_alert.time<=scope[1] or any(lo<=raw_alert.time<=hi for lo,hi in other):
                retained.append(raw_alert)
                continue
            # 无源流水号时，同键重复行无法逐次区分。有明确回执的同键记录留给人工复核。
            if cited[raw_alert.key]:
                retained.append(raw_alert)
            else:
                lost.append(raw_alert)
        if lost:
            candidates[fp]=(row,retained,lost)
        else:
            rejects["没有证实在报告窗口之外的遗漏"]+=1
    payload=[[fp,[[a.key,a.count] for a in sorted(lost)]] for fp,(row,retained,lost) in candidates.items()]
    summary={"date":day,"legacy_audit_groups":len(listed),"verified_groups":len(candidates),
             "verified_missing_hits":sum(a.count for row,_,lost in candidates.values() for a in lost),
             "untouched":dict(rejects),"plan_sha256":agg.digest(payload)}
    return candidates,summary


def apply_plan(conn,candidates,events):
    now=utils.fmt(datetime.now())
    conn.execute("BEGIN IMMEDIATE")
    try:
        for fp,(previous,retained,lost) in candidates.items():
            row=conn.execute("SELECT * FROM daily_events WHERE fingerprint=?",(fp,)).fetchone()
            if not row or dict(row)!=dict(previous):
                raise RuntimeError("待修复事件状态已变化，请重新回放")
            agg.archive(conn,row,"历史回放：确认未覆盖的原始告警已重新排队",now)
            if retained:
                latest=max(retained,key=lambda a:a.time)
                conn.execute("""UPDATE daily_events SET event_count=?,first_seen=?,last_seen=?,src_port=?,
                    src_port_count=? WHERE fingerprint=?""",
                    (sum(a.count for a in retained),min(a.time for a in retained),latest.time,latest.src_port,
                     len({a.src_port for a in retained}),fp))
            else:
                conn.execute("UPDATE daily_events SET state='archived',event_count=0 WHERE fingerprint=?",(fp,))
        orchestrator.store_events(conn,events,repair=True,commit=False)
        expected=sum(a.count for _,_,lost in candidates.values() for a in lost)
        actual=0
        for event in events:
            for atom in event["members"]:
                check=conn.execute("SELECT hits-covered FROM event_alerts WHERE alert_key=?",(atom.key,)).fetchone()
                if not check or check[0]!=atom.count:
                    raise RuntimeError("恢复后的原始告警不能精确对账")
                actual+=int(check[0])
        if expected!=actual:
            raise RuntimeError("回队列次数与审核结果不一致")
        conn.commit()
    except BaseException:
        conn.rollback()
        raise


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--date",required=True)
    p.add_argument("--db",type=Path,required=True)
    p.add_argument("--reports",type=Path,required=True)
    p.add_argument("--audit",type=Path,required=True)
    p.add_argument("--raw",type=Path)
    p.add_argument("--summary",type=Path)
    p.add_argument("--apply-plan-sha")
    p.add_argument("--backup",type=Path)
    args=p.parse_args()
    source=json.loads(args.audit.read_text(encoding="utf-8"))
    if source["alert_date"]!=args.date:
        p.error("审计清单与回放日期不同")
    if args.apply_plan_sha:
        if not args.backup or args.backup.exists() or not args.db.is_file():
            p.error("执行回队列前需要提供全新的备份文件路径")
        with sqlite3.connect(args.db.resolve().as_uri()+"?mode=ro",uri=True) as original:
            with sqlite3.connect(args.backup) as backup:
                original.backup(backup)
    if args.apply_plan_sha:
        conn=orchestrator.connect_state(str(args.db))
    else:
        conn=sqlite3.connect(":memory:")
        conn.row_factory=sqlite3.Row
        snapshot=sqlite3.connect(args.db.resolve().as_uri()+"?mode=ro",uri=True)
        try:
            snapshot.backup(conn)
        finally:
            snapshot.close()
        conn.executescript(orchestrator.SCHEMA)
        orchestrator._migrate(conn)
    originals=read_raw(args.raw,args.date)
    candidates,summary=create_plan(conn,args.date,{x["fingerprint"] for x in source["affected_groups"]},
                                 args.reports,originals)
    restored=defaultdict(list)
    for _,_,lost in candidates.values():
        for alert in lost:
            restored[alert.time[:10]].append(alert)
    roles=agg.load_roles(config.BASE_DIR)
    events=[]
    for date,alerts in restored.items():
        events.extend(agg.group_alerts(alerts,date,roles,{}, {},utils.direction_of,utils.category_of))
    orchestrator.score_events(events,{"src":set(),"dst":set(),"triple_count":{}})
    summary["regrouped_pending_events"]=len(events)
    summary["mode_counts"]=dict(Counter(e["identity_mode"] for e in events))
    if args.apply_plan_sha:
        if args.apply_plan_sha!=summary["plan_sha256"]:
            p.error("回放结果变化，未恢复队列")
        apply_plan(conn,candidates,events)
        summary["applied"]=True
    else:
        apply_plan(conn,candidates,events)
        summary["applied"]=False
    conn.close()
    if args.summary:
        args.summary.write_text(json.dumps(summary,ensure_ascii=False,indent=2),encoding="utf-8")
    print(json.dumps(summary,ensure_ascii=False,indent=2))


if __name__=="__main__":
    main()
