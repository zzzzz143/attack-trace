"""原始告警明细、按时段分组和可复核的报告结算。"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import sqlite3
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any, NamedTuple


class PullIncomplete(RuntimeError):
    """任何分片不完整时放弃整次取数。"""


class Alert(NamedTuple):
    time: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str
    attack: str
    severity: str
    action: str
    device: str
    application: str
    http_host: str
    count: int

    @property
    def key(self) -> str:
        return digest(self[:10])

    @property
    def relationship(self) -> tuple:
        return (self.src_ip, self.src_port, self.dst_ip, self.dst_port, self.protocol)


SCHEMA = """
CREATE TABLE IF NOT EXISTS event_alerts (
    alert_key TEXT PRIMARY KEY,
    event_id TEXT NOT NULL,
    raw_json TEXT NOT NULL,
    hits INTEGER NOT NULL CHECK(hits > 0),
    covered INTEGER NOT NULL DEFAULT 0 CHECK(covered >= 0 AND covered <= hits)
);
CREATE INDEX IF NOT EXISTS idx_event_alerts_event ON event_alerts(event_id);
CREATE TABLE IF NOT EXISTS alert_report_coverage (
    alert_key TEXT NOT NULL,
    report_path TEXT NOT NULL,
    evidence_hits INTEGER NOT NULL,
    PRIMARY KEY(alert_key, report_path)
);
CREATE TABLE IF NOT EXISTS alert_report_supplements (
    event_id TEXT PRIMARY KEY,
    alert_date TEXT NOT NULL,
    account TEXT NOT NULL,
    worker_id TEXT NOT NULL,
    status TEXT NOT NULL,
    report_path TEXT,
    credited INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_report_supplements_status ON alert_report_supplements (status,alert_date);
CREATE TABLE IF NOT EXISTS legacy_event_archive (
    fingerprint TEXT PRIMARY KEY,
    original_json TEXT NOT NULL,
    reason TEXT NOT NULL,
    archived_at TEXT NOT NULL
);
"""

FIELDS = ("time", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "attack", "severity", "action", "device")
PLACEHOLDERS = {"", "n/a", "n\\a", "none", "null", "-", "unknown", "未认证"}


def pack(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def digest(values):
    return hashlib.sha256(pack(values).encode("utf-8")).hexdigest()


def time_text(value):
    return datetime.fromisoformat(str(value).strip()).strftime("%Y-%m-%d %H:%M:%S")


def protocol(value):
    value = str(value or "").strip().upper()
    return {"6":"TCP", "17":"UDP", "1":"ICMP", "58":"ICMPV6"}.get(value, value)


def canonical(items):
    time, src, sport, dst, dport, proto, attack, severity, action, dev = items
    port_a, port_b = int(sport), int(dport)
    if not (0 <= port_a <= 65535 and 0 <= port_b <= 65535):
        raise ValueError("端口越界")
    return (time_text(time), str(ipaddress.IPv4Address(src)), port_a, str(ipaddress.IPv4Address(dst)),
            port_b, protocol(proto), str(attack).strip(), str(severity).strip().upper(),
            str(action).strip(), str(ipaddress.IPv4Address(dev)) if dev else "")


def from_row(row):
    if len(row) != 13 or int(row[12]) < 1:
        raise ValueError("原始告警结果不完整")
    return Alert(*canonical(row[:10]), str(row[10] or ""), str(row[11] or ""), int(row[12]))


def raw_dictionary(alert):
    return dict(zip(FIELDS, alert[:10]))


def count_alert_rows(rows) -> Counter:
    """Prove occurrences by the same canonical fields used by the alert queue."""
    hits = Counter()
    for raw in rows:
        try:
            hits[digest(canonical([raw[key] for key in FIELDS]))] += 1
        except (KeyError, ValueError, TypeError):
            continue
    return hits


def report_evidence(report_path):
    if not report_path or not Path(report_path).is_file():
        return {}
    try:
        data = json.loads(Path(f"{report_path}.json").read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return {}
    return data if isinstance(data, dict) else {}


def verified_counts(evidence) -> Counter:
    """Read explicit receipts. Older account reports saved the vetted rows separately."""
    if "coverage_receipts" in evidence:
        receipts = evidence["coverage_receipts"]
        if not isinstance(receipts, dict):
            return Counter()
        return Counter({key: hits for key, hits in receipts.items()
                        if isinstance(key, str) and re.fullmatch(r"[a-f0-9]{64}", key)
                        and type(hits) is int and hits > 0})
    rows = evidence.get("alerts_detail")
    return count_alert_rows(rows) if evidence.get("kind") == "outbound" and isinstance(rows, list) else Counter()


def reported_alerts(report_path) -> Counter:
    """Settle against explicit receipts; retain support for pre-upgrade reports."""
    evidence = report_evidence(report_path)
    counts = verified_counts(evidence)
    if "coverage_receipts" in evidence:
        return counts
    raw = evidence.get("raw_alerts")
    # Both arrays can describe the same occurrences. Preserve the highest proof count.
    return counts | count_alert_rows(raw) if isinstance(raw, list) else counts


def windows(first, last, minutes):
    start = datetime.fromisoformat(first)
    end = datetime.fromisoformat(last)
    while start < end:
        stop = min(end, start + timedelta(minutes=minutes))
        yield start, stop
        start = stop


def fetch_alerts(first, last, query, benign, *, workers=6, ceiling=20000):
    """空结果是成功结果，连接失败或达到上限都必须显式处理。"""
    if ceiling < 1:
        raise ValueError("明细查询上限须为正数")

    def slice_rows(interval):
        a, b = interval
        rows = query(f"""
            SELECT toString(timestamp),toString(SrcIPAddr),SrcPort,toString(DstIPAddr),DstPort,
                   Protocol,AttackName,Severity,Action,toString(source_ip),
                   any(Application),any(HttpHost),count()
            FROM logs_db.huawei_ips_logs
            WHERE timestamp >= '{a}' AND timestamp < '{b}' AND ({benign})
            GROUP BY timestamp,SrcIPAddr,SrcPort,DstIPAddr,DstPort,Protocol,AttackName,Severity,Action,source_ip
            LIMIT {ceiling + 1} FORMAT TSV
        """)
        if rows is None:
            raise PullIncomplete(f"告警切片无可信响应 {a}")
        if len(rows) >= ceiling + 1:
            seconds = int((b-a).total_seconds())
            if seconds <= 1:
                raise PullIncomplete(f"单秒明细超过上限 {a}")
            middle = a + timedelta(seconds=seconds//2)
            return slice_rows((a,middle)) + slice_rows((middle,b))
        result = [from_row(row) for row in rows]
        if any(not (str(a) <= row.time < str(b)) for row in result):
            raise PullIncomplete(f"告警切片包含范围外记录 {a}")
        return result

    unique = {}
    try:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for block in pool.map(slice_rows, windows(first,last,5)):
                for alert in block:
                    pid = alert.key
                    prior = unique.get(pid)
                    unique[pid] = alert._replace(count=alert.count+prior.count) if prior else alert
    except Exception as exc:
        raise PullIncomplete(f"告警取数未完成（{type(exc).__name__}）") from exc
    return list(unique.values())


@lru_cache(maxsize=3)
def _role_file(path, stamp):
    try:
        content = json.loads(Path(path).read_text(encoding="utf-8"))
        if content["version"] == 1:
            return content["addresses"]
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return {}


def load_roles(base_dir):
    path = Path(os.environ.get("IP_ROLE_EVIDENCE_PATH") or Path(base_dir)/"data"/"ip_role_evidence.json")
    try:
        stamp = path.stat()
    except FileNotFoundError:
        return {}
    return _role_file(str(path), (stamp.st_mtime_ns,stamp.st_size))


def observed_role(roles, ip, moment):
    at = str(moment)[:19]
    for role in ("shared","stable"):
        for interval in roles.get(ip,{}).get(role,()):
            if interval[0] <= at <= interval[1]:
                return role, digest((role,ip,*interval))[:24]
    return "", ""


def read_leases(ips, first, last, maria_soft):
    """使用保存的会话起止时间。账号留在内存，分组只保存摘要。"""
    stable = sorted({str(ipaddress.IPv4Address(ip)) for ip in ips})
    results = defaultdict(list)
    for offset in range(0,len(stable),350):
        batch = stable[offset:offset+350]
        flags = ",".join("%s" for _ in batch)

        def look(cur):
            cur.execute(f"""SELECT ipv4, username, mac, start_time, last_time
                FROM host_histories WHERE ipv4 IN ({flags}) AND start_time <= %s AND last_time >= %s
                  AND (deleted_at IS NULL OR deleted_at >= start_time)
                LIMIT 30001""",(*batch,last,first))
            return cur.fetchall()

        rows = maria_soft(look)
        if rows is None or len(rows)>=30001:
            continue
        for ip, account, mac, t0, t1 in rows:
            name = str(account or "").strip()
            if name.lower() in PLACEHOLDERS:
                continue
            try:
                start,stop=time_text(t0),time_text(t1)
            except (ValueError,TypeError):
                continue
            if start <= stop:
                results[str(ip)].append((start,stop,digest((name,str(mac or ""),start,stop))[:24]))
    return results


def _one_span(records, moment):
    active = {key for first,last,key in records if first <= moment <= last}
    return next(iter(active)) if len(active)==1 else ""


def read_nat_windows(alerts, roles, query):
    """只查询有共享出口观察记录的告警五元组。匹配不到区间时逐时点保留。"""
    batches = defaultdict(set)
    for alert in alerts:
        if not alert.src_port or alert.src_ip not in roles or not roles[alert.src_ip].get("shared"):
            continue
        if alert.protocol not in {"TCP","UDP"}:
            continue
        start = datetime.fromisoformat(alert.time)
        start = start.replace(minute=start.minute//3*3,second=0)
        batches[start].add(alert.relationship)

    def look(job):
        start, keys = job
        lo, hi = start-timedelta(minutes=2),start+timedelta(minutes=3)
        tokens = ",".join(f"(toIPv4('{a}'),{p},toIPv4('{b}'),{q},{6 if proto=='TCP' else 17})"
                          for a,p,b,q,proto in keys)
        try:
            rows = query(f"""
                SELECT toString(nat_ip),nat_port,toString(dest_ip),dest_port,protocol,
                       toString(src_ip),start_time,end_time
                FROM logs_db.iwan_flow
                WHERE start_time >= '{lo}' AND start_time < '{hi}'
                  AND (nat_ip,nat_port,dest_ip,dest_port,protocol) IN ({tokens})
                  AND src_ip!=nat_ip AND end_time>=start_time
                LIMIT 12001 FORMAT TSV""")
            if not rows or len(rows)>=12001:
                return []
            return [((a,int(p),b,int(q),protocol(proto)),time_text(t0),time_text(t1),
                     digest((source,time_text(t0),time_text(t1)))[:24])
                    for a,p,b,q,proto,source,t0,t1 in rows]
        except Exception:
            return []

    jobs=[]
    for start, keys in batches.items():
        ordered=sorted(keys)
        jobs.extend((start,ordered[i:i+160]) for i in range(0,len(ordered),160))
    found=defaultdict(set)
    with ThreadPoolExecutor(max_workers=4) as pool:
        for rows in pool.map(look,jobs):
            for relation,t0,t1,span in rows:
                found[relation].add((t0,t1,span))
    return found


def group_alerts(alerts, date, roles, leases, nat_ranges, direction_of, category_of):
    groups = {}
    for alert in alerts:
        observed, label = observed_role(roles,alert.src_ip,alert.time)
        nat_span = _one_span(nat_ranges.get(alert.relationship,()),alert.time)
        lease = _one_span(leases.get(alert.src_ip,()),alert.time)
        if observed=="shared" or nat_span:
            mode, scope, port = "nat", ("span:" + nat_span) if nat_span else ("at:" + alert.time), alert.src_port
        elif observed=="stable":
            mode, scope, port = "stable", label, 0
        elif lease:
            mode, scope, port = "lease", lease, 0
        else:
            # 未归属的分组仅作为队列整理。组内保留每条告警真实时刻和端口。
            minute = int(alert.time[14:16])
            mode, scope, port = "unknown", f"{alert.time[:14]}{minute//5*5:02d}", alert.src_port
        group = (date,alert.src_ip,alert.dst_ip,alert.dst_port,alert.protocol,
                 alert.attack,alert.severity,alert.action,mode,scope,port)
        fp=digest(group)
        if fp not in groups:
            direction=direction_of(alert.src_ip,alert.dst_ip)
            groups[fp]={"fingerprint":fp,"alert_date":date,"src_ip":alert.src_ip,"src_port":alert.src_port,
                "dst_ip":alert.dst_ip,"dst_port":alert.dst_port,"protocol":alert.protocol,"attack_name":alert.attack,
                "severity":alert.severity,"action":alert.action,"application":alert.application,
                "http_host":alert.http_host,"direction":direction,"category":category_of(alert.attack,direction),
                "identity_mode":mode,"identity_scope":scope,"identity_port":port if mode=="nat" else 0,"members":[]}
        groups[fp]["members"].append(alert)
    for event in groups.values():
        apply_members(event,event["members"])
    return list(groups.values())


def apply_members(event, alerts):
    alerts=sorted(alerts,key=lambda alert:(alert.time,alert.src_port,alert.device))
    if alerts:
        last=alerts[-1]
        event.update(first_seen=alerts[0].time,last_seen=last.time,src_port=last.src_port,
                     anchor_alert_key=last.key,
                     application=last.application,http_host=last.http_host,
                     event_count=sum(alert.count for alert in alerts),src_port_count=len({alert.src_port for alert in alerts}))
    return event


def legacy_ids(date, alert):
    base=f"{date}|{alert.src_ip}|{alert.dst_ip}|{alert.dst_port}|{alert.attack}|{alert.action}"
    return (hashlib.sha1(base.encode()).hexdigest(),
            hashlib.sha1(f"{base}|{alert.src_port}".encode()).hexdigest())


def pending_members(conn, event_id):
    rows=conn.execute("SELECT raw_json,hits-covered FROM event_alerts WHERE event_id=? AND covered<hits",(event_id,))
    return [Alert(*json.loads(data))._replace(count=int(left)) for data,left in rows]


def archive(conn, row, reason, now):
    conn.execute("INSERT OR IGNORE INTO legacy_event_archive VALUES (?,?,?,?)",
                 (row["fingerprint"],pack(dict(row)),reason,now))


def refresh_group(conn, event_id):
    totals=conn.execute("""SELECT coalesce(sum(hits),0),coalesce(sum(covered),0),
        min(json_extract(raw_json,'$[0]')),max(json_extract(raw_json,'$[0]')),
        count(DISTINCT json_extract(raw_json,'$[2]'))
        FROM event_alerts WHERE event_id=?""",(event_id,)).fetchone()
    conn.execute("""UPDATE daily_events SET event_count=?,covered_count=?,
        first_seen=coalesce(?,first_seen),last_seen=coalesce(?,last_seen),src_port_count=?
        WHERE fingerprint=?""",(*totals,event_id))
    return int(totals[0]),int(totals[1])


def add_report(conn, report_path, evidence, *, allowed, event_date=None):
    """逐条结算。对没有独立日志序号的完全重复行，取单份报告能证明的最大次数。"""
    changed=Counter()
    for raw_id, number in evidence.items():
        row=conn.execute("""SELECT a.event_id,a.hits,a.covered,e.alert_date,e.state,e.identity_mode,
                   e.identity_scope,e.src_ip,e.dst_ip,a.alert_key,e.direction,
                   EXISTS(SELECT 1 FROM alert_report_supplements s WHERE s.event_id=e.fingerprint
                          AND s.status='waiting') AS supplement_waiting
            FROM event_alerts AS a JOIN daily_events AS e ON e.fingerprint=a.event_id
            WHERE a.alert_key=?""",(raw_id,)).fetchone()
        if not row or (event_date and row[3]!=event_date) or not allowed(row):
            continue
        receipt=min(number,int(row[1]))
        if receipt<=int(row[2]):
            continue
        conn.execute("""INSERT INTO alert_report_coverage VALUES (?,?,?)
              ON CONFLICT(alert_key,report_path) DO UPDATE SET evidence_hits=max(evidence_hits,excluded.evidence_hits)""",
                     (raw_id,report_path,receipt))
        conn.execute("UPDATE event_alerts SET covered=? WHERE alert_key=?",(receipt,raw_id))
        changed[row[0]]+=receipt-int(row[2])
    return changed
