"""Verify NAT alerts from confirmed account sessions while reverse tracing continues."""

from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from datetime import timedelta
import json
from pathlib import Path
import sqlite3
from threading import BoundedSemaphore, Lock

import alert_aggregation as aggregation
import utils
from evidence_snapshot import CURRENT as CURRENT_EVIDENCE


SLICE_MINUTES = 3
MAX_CANDIDATES = 128
MAX_FLOW_ROWS = 4000


def matching_identities(account, alerts, start, stop, *, gateway_account=False):
    """Return exact alert keys with supported account and NAT evidence."""
    alerts = [a for a in alerts if a.protocol in {"TCP", "UDP"} and a.src_port and a.dst_port]
    if not alerts:
        return {}
    sessions = defaultdict(list)
    for session in utils.user_ip_lifecycles(account, start, stop):
        if session.get("cgnat") and session.get("start") and session.get("end"):
            sessions[session["ip"]].append((str(session["start"]), str(session["end"])))
    if not gateway_account:
        windows = [period for spans in sessions.values() for period in spans]
        alerts = [a for a in alerts if any(lo <= a.time <= hi for lo, hi in windows)]
    if not alerts:
        return {}

    keys = sorted({a.relationship for a in alerts})
    tuples = ",".join(f"(toIPv4('{utils.check_ip(src)}'),{sport},toIPv4('{utils.check_ip(dst)}'),{dport},"
                      f"{6 if protocol == 'TCP' else 17})" for src, sport, dst, dport, protocol in keys)
    lo = utils.fmt(start - timedelta(minutes=1))
    hi = utils.fmt(stop + timedelta(seconds=5))
    # Query every inner address for these exact external flow tuples, so a
    # competing mapping can veto a match from the candidate account.
    snapshot = CURRENT_EVIDENCE.get()
    flow_rows = snapshot.forward("iwan", keys, lo, hi, MAX_FLOW_ROWS + 1) if snapshot else None
    if flow_rows is None:
        flow_rows = utils.ch(f"""
        SELECT toString(nat_ip), nat_port, toString(dest_ip), dest_port, protocol,
               toString(src_ip), account, start_time, end_time
        FROM logs_db.iwan_flow
        WHERE start_time BETWEEN '{lo}' AND '{hi}'
          AND (nat_ip,nat_port,dest_ip,dest_port,protocol) IN ({tuples})
          AND src_ip != nat_ip AND end_time >= start_time
        LIMIT {MAX_FLOW_ROWS + 1} FORMAT TSV""", timeout=15)
    nat_rows = snapshot.forward("edge", keys, lo, hi, MAX_FLOW_ROWS + 1) if snapshot else None
    if nat_rows is None:
        nat_rows = utils.ch(f"""
        SELECT toString(nat_address), nat_port, toString(destination_address), destination_port,
               protocol_number, toString(source_address), '', timestamp, timestamp
        FROM logs_db.nat_logs
        WHERE timestamp BETWEEN '{lo}' AND '{hi}'
          AND (nat_address,nat_port,destination_address,destination_port,protocol_number) IN ({tuples})
          AND source_address != nat_address
        LIMIT {MAX_FLOW_ROWS + 1} FORMAT TSV""", timeout=15)
    if len(flow_rows) > MAX_FLOW_ROWS or len(nat_rows) > MAX_FLOW_ROWS:
        return {}

    by_flow = defaultdict(list)
    for src, sport, dst, dport, protocol, inner, user, first, last in (*flow_rows, *nat_rows):
        by_flow[(src, int(sport), dst, int(dport), aggregation.protocol(protocol))].append(
            (inner, aggregation.time_text(first), aggregation.time_text(last), user.strip()))

    verified = {}
    for alert in alerts:
        at = utils.parse_ts(alert.time)
        before = utils.fmt(at - timedelta(seconds=5))
        after = utils.fmt(at + timedelta(seconds=5))
        near = [r for r in by_flow[alert.relationship] if r[1] <= after and r[2] >= before]
        inners = {row[0] for row in near}
        if len(inners) != 1 or any(row[3] and row[3] != account for row in near):
            continue
        inner = next(iter(inners))
        active = [row for row in near if row[1] <= alert.time <= row[2]]
        if not active:
            continue
        session_covers = any(lo <= alert.time <= hi for lo, hi in sessions[inner])
        gateway_covers = gateway_account and any(row[3] == account for row in active)
        if not session_covers and not gateway_covers:
            continue
        identity = utils.identity_by_ip(inner, start, stop, at=at) or {}
        username = identity.get("username")
        if identity.get("ambiguous_accounts") or (username and username != account):
            continue
        if not (session_covers and username == account):
            if not gateway_covers:
                continue
            identity = {"username": account, "source": "iwan_flow"}
        mac = identity.get("mac")
        if mac:
            wireless = utils.wlan_crosscheck(inner, mac, at)
            if wireless.get("checked") and not wireless.get("ip_match"):
                continue
        verified[alert.key] = (
            alert, inner, identity,
        )
    return verified


class ForwardNatSearch:
    """One bounded, optional forward search beside the normal reverse workers."""

    def __init__(self, state_db, worker_id, *, scoped=False, enabled=True):
        self._database = Path(state_db).resolve().as_uri() + "?mode=ro"
        self._worker_id = worker_id
        self._scoped = scoped
        self._pool = ThreadPoolExecutor(max_workers=1) if enabled else None
        self._slots = BoundedSemaphore(2)
        self._lock = Lock()
        self._offered = set()
        self._proofs = {}
        self._proof_accounts = set()
        self._conflicts = set()
        self.reuses = 0
        self.failures = 0
        self.covered = 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        if self._pool is not None:
            self._pool.shutdown()

    def offer(self, account, event, *, gateway_account=False):
        if self._pool is None:
            return
        moment = utils.parse_ts(event["last_seen"])
        start = moment.replace(minute=moment.minute // SLICE_MINUTES * SLICE_MINUTES, second=0, microsecond=0)
        scope = (account, start)
        with self._lock:
            if scope in self._offered or not self._slots.acquire(blocking=False):
                return
            self._offered.add(scope)
            task = self._pool.submit(copy_context().run, self._search, account, event["alert_date"], start,
                                     event.get("anchor_alert_key"), gateway_account)
        task.add_done_callback(lambda _: self._slots.release())

    def _search(self, account, day, start, anchor, gateway_account):
        stop = start + timedelta(minutes=SLICE_MINUTES)
        try:
            conn = sqlite3.connect(self._database, uri=True, timeout=3)
            try:
                rows = conn.execute("""
                    SELECT a.raw_json FROM daily_events e JOIN event_alerts a ON a.event_id=e.fingerprint
                    WHERE e.alert_date=? AND e.direction='OUTBOUND' AND e.identity_mode IN ('nat','unknown')
                      AND e.last_seen>=? AND e.last_seen<? AND a.covered<a.hits
                      AND (e.worker=? AND e.state='running' OR ?=0 AND e.state='pending')
                    ORDER BY e.risk_score DESC, a.alert_key LIMIT ?
                    """, (day, utils.fmt(start), utils.fmt(stop), self._worker_id,
                          int(self._scoped), MAX_CANDIDATES)).fetchall()
            finally:
                conn.close()
            alerts = [aggregation.Alert(*json.loads(raw)) for raw, in rows]
            alerts = [a for a in alerts if a.key != anchor and utils.fmt(start) <= a.time < utils.fmt(stop)]
            proofs = matching_identities(account, alerts, start, stop, gateway_account=gateway_account)
        except (ValueError, TypeError, sqlite3.Error, utils.CHError, utils.DBError):
            with self._lock:
                self.failures += 1
            return

        with self._lock:
            for key, proof in proofs.items():
                previous = self._proofs.get(key)
                if previous is not None and (previous[1], previous[2]["username"]) != (proof[1], account):
                    self._conflicts.add(key)
                    self._proofs.pop(key)
                elif key not in self._conflicts:
                    self._proofs[key] = proof
                    self._proof_accounts.add(account)

    def identity_for(self, event):
        with self._lock:
            proof = self._proofs.get(event.get("anchor_alert_key"))
            if proof is None:
                return None
            alert, inner, identity = proof
            self.reuses += 1
        gateway_account = identity["username"] if identity.get("source") == "iwan_flow" else None
        return {"identity": dict(identity), "cgnat_ip": inner, "direct": False, "outcome": "attributed",
                "iwan_account": gateway_account,
                "nat_offset_sec": 0, "chain": [
                    f"账号会话与 NAT 五元组正向核验：{identity['username']} → {inner} → "
                    f"{alert.src_ip}:{alert.src_port}，告警时刻 {alert.time}。"
                ]}

    def can_cover(self, key, account, event):
        with self._lock:
            proof = self._proofs.get(key)
        if proof is None or proof[2]["username"] != account:
            return False
        alert = proof[0]
        return (alert.dst_ip, alert.dst_port, alert.protocol, alert.attack, alert.severity, alert.action) == (
            event["dst_ip"], event["dst_port"], event["protocol"], event["attack_name"],
            event["severity"], event["action"],
        )

    def has_proofs(self, account):
        with self._lock:
            return account in self._proof_accounts

    def metrics(self):
        return {"forward_scopes": len(self._offered), "forward_proofs": len(self._proofs),
                "forward_reuses": self.reuses, "forward_failures": self.failures,
                "forward_covered_alerts": self.covered}
