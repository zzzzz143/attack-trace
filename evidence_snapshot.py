"""Read-only batch evidence for historical NAT attribution."""

from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timedelta
import ipaddress
from itertools import islice
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import time


CURRENT = ContextVar("evidence_snapshot", default=None)
BIN = timedelta(minutes=3)
PROBE = timedelta(seconds=60)
KEY_LIMIT = 128
ROW_LIMIT = 20000
VERSION = 1

SCHEMA = """
CREATE TABLE metadata (version INTEGER, alert_date VARCHAR, created_at TIMESTAMP);
CREATE TABLE nat (source VARCHAR, public_ip VARCHAR, public_port UINTEGER, dest_ip VARCHAR,
    dest_port UINTEGER, protocol UINTEGER, inner_ip VARCHAR, account VARCHAR,
    started TIMESTAMP, ended TIMESTAMP);
CREATE TABLE history (ip VARCHAR, bucket TIMESTAMP, username VARCHAR, mac VARCHAR,
    ac VARCHAR, ap VARCHAR, status VARCHAR, started TIMESTAMP, ended TIMESTAMP);
CREATE TABLE wireless (ip VARCHAR, username VARCHAR, mac VARCHAR, recorded TIMESTAMP);
CREATE TABLE coverage (source VARCHAR, ip VARCHAR, port UINTEGER, started TIMESTAMP, ended TIMESTAMP);
"""

NAT_SOURCES = {
    "iwan": ("iwan_flow", "nat_ip", "dest_ip", "dest_port", "protocol", "src_ip", "account", "start_time", "end_time"),
    "edge": ("nat_logs", "nat_address", "destination_address", "destination_port", "protocol_number",
             "source_address", "''", "timestamp", "timestamp"),
}


def date_string(value):
    return value.strftime("%Y-%m-%d %H:%M:%S")


def instant(value):
    return value if isinstance(value, datetime) else datetime.fromisoformat(str(value))


def bins(lo, hi):
    """Return the fixed, half-open three-minute slices intersecting [lo, hi]."""
    start = lo.replace(minute=lo.minute - lo.minute % 3, second=0, microsecond=0)
    while start <= hi:
        yield start
        start += BIN


def batches(groups):
    for start, keys in sorted(groups.items()):
        iterator = iter(sorted(keys))
        while keys := tuple(islice(iterator, KEY_LIMIT)):
            yield start, keys


def nat_rows(query, source, start, keys):
    table, public, dest, dest_port, protocol, inner, account, timestamp, end = NAT_SOURCES[source]
    tuples = ",".join(f"(toIPv4('{ipaddress.IPv4Address(ip)}'),{int(port)})" for ip, port in keys)
    return query(f"""
        SELECT toString({public}), nat_port, toString({dest}), {dest_port}, {protocol},
               toString({inner}), {account}, {timestamp}, {end}
        FROM logs_db.{table}
        WHERE {timestamp} >= '{date_string(start)}' AND {timestamp} < '{date_string(start + BIN)}'
          AND ({public},nat_port) IN ({tuples})
        LIMIT {ROW_LIMIT + 1} FORMAT TSV
        SETTINGS skip_unavailable_shards=0""", timeout=30)


def wireless_rows(query, start, ips):
    keys = ",".join(f"toIPv4('{ipaddress.IPv4Address(ip)}')" for ip in ips)
    return query(f"""
        SELECT toString(user_ip), username, user_mac, timestamp
        FROM logs_db.syslog_wlan_data
        WHERE timestamp >= '{date_string(start)}' AND timestamp < '{date_string(start + BIN)}'
          AND user_ip IN ({keys}) AND username != ''
        LIMIT {ROW_LIMIT + 1} FORMAT TSV
        SETTINGS skip_unavailable_shards=0""", timeout=30)


def history_rows(maria, start, ips):
    placeholders = ",".join(["%s"] * len(ips))

    def fetch(cursor):
        cursor.execute(f"""
            SELECT ipv4, username, mac, ac, ap, status, start_time, last_time
            FROM host_histories
            WHERE ipv4 IN ({placeholders}) AND start_time < %s AND last_time >= %s
            LIMIT {ROW_LIMIT + 1}
        """, (*ips, date_string(start + BIN), date_string(start)))
        return cursor.fetchall()

    return maria(fetch, default=None, timeout=30)


def collect(source, fetch, groups, *, workers):
    """An empty success certifies coverage. Errors and capped sets certify nothing."""
    import utils

    def read(job):
        start, keys = job
        rows = None
        try:
            rows = fetch(start, keys)
            if rows is not None and len(rows) <= ROW_LIMIT:
                return [(source, start, keys, rows)], 0
        except (OSError, utils.CHError, utils.DBError):
            pass
        # Try two smaller sets only when the returned rows hit the safety cap.
        if len(keys) > 1 and rows is not None and len(rows) > ROW_LIMIT:
            midpoint = len(keys) // 2
            left, nleft = read((start, keys[:midpoint]))
            right, nright = read((start, keys[midpoint:]))
            return left + right, nleft + nright
        return [], 1

    with ThreadPoolExecutor(max_workers=workers) as pool:
        yield from pool.map(read, batches(groups))


def add_batch(db, source, start, keys, rows):
    nat = source in NAT_SOURCES
    if rows:
        if nat:
            db.executemany("INSERT INTO nat VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                           [(source, *row) for row in rows])
        elif source == "history":
            db.executemany("INSERT INTO history VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                           [(row[0], start, *row[1:]) for row in rows])
        else:
            db.executemany("INSERT INTO wireless VALUES (?, ?, ?, ?)", rows)
    coverage = keys if nat else [(ip, 0) for ip in keys]
    db.executemany("INSERT INTO coverage VALUES (?, ?, ?, ?, ?)",
                   [(source, ip, port, start, start + BIN) for ip, port in coverage])


def build(path, day, alerts, *, workers=4):
    """Publish a portable immutable DuckDB snapshot for the supplied alert batch."""
    import config
    import duckdb
    import utils

    path = Path(path).resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    ports = defaultdict(set)
    for alert in alerts:
        if alert.src_port and alert.protocol in {"TCP", "UDP"}:
            at = instant(alert.time)
            for start in bins(at - PROBE, at + PROBE):
                ports[start].add((alert.src_ip, alert.src_port))
    notes = {"snapshot_failed_batches": 0}
    with TemporaryDirectory(prefix=".evidence-", dir=path.parent) as temp:
        staging = Path(temp) / "snapshot.duckdb"
        with duckdb.connect(str(staging), config={"threads": 2}) as db:
            db.execute(SCHEMA)
            db.execute("INSERT INTO metadata VALUES (?, ?, now())", (VERSION, day))
            db.execute("BEGIN TRANSACTION")
            history = defaultdict(set)
            wireless = defaultdict(set)
            wlan_padding = timedelta(seconds=max(config.NAT_MATCH_TOLERANCE, config.WIRELESS_SESSION_GAP))
            for source in NAT_SOURCES:
                def fetch(start, keys):
                    return nat_rows(utils.ch, source, start, keys)

                for complete, failed in collect(source, fetch, ports, workers=workers):
                    notes["snapshot_failed_batches"] += failed
                    for entry in complete:
                        add_batch(db, *entry)
                        for row in entry[3]:
                            inner, at = str(ipaddress.IPv4Address(row[5])), instant(row[7])
                            for bucket in bins(at - PROBE, at + PROBE):
                                history[bucket].add(inner)
                            for bucket in bins(at - PROBE - wlan_padding, at + PROBE + wlan_padding):
                                wireless[bucket].add(inner)
            for source, groups, fetch in (
                ("history", history, lambda start, keys: history_rows(utils.maria_soft, start, keys)),
                ("wireless", wireless, lambda start, keys: wireless_rows(utils.ch, start, keys)),
            ):
                for complete, failed in collect(source, fetch, groups, workers=workers):
                    notes["snapshot_failed_batches"] += failed
                    for entry in complete:
                        add_batch(db, *entry)
            db.execute("COMMIT")
            db.execute("CREATE INDEX nat_lookup ON nat(public_ip)")
            db.execute("CREATE INDEX history_lookup ON history(ip)")
            db.execute("CREATE INDEX wireless_lookup ON wireless(ip)")
            db.execute("CHECKPOINT")
        try:
            os.link(staging, path)
        except FileExistsError:
            pass
    return notes


class Snapshot:
    def __init__(self, path, day):
        import duckdb

        self.db = duckdb.connect(str(path), read_only=True, config={"threads": 2})
        self.lock = threading.Lock()
        self.token = object()
        self.metrics = {f"snapshot_{name}_{outcome}": 0 for name in ("nat", "history", "wireless", "forward", "carrier")
                        for outcome in ("hit", "miss")}
        try:
            if self.db.execute("SELECT version, alert_date FROM metadata").fetchone() != (VERSION, day):
                raise ValueError("证据快照的日期或版本与当前跑批不一致")
            self.cover = defaultdict(list)
            for source, ip, port, lo, hi in self.db.execute("SELECT * FROM coverage ORDER BY started").fetchall():
                spans = self.cover[source, ip, port]
                if spans and lo <= spans[-1][1]:
                    spans[-1] = (spans[-1][0], max(hi, spans[-1][1]))
                else:
                    spans.append((lo, hi))
        except BaseException:
            self.db.close()
            raise

    def close(self):
        self.db.close()

    def complete(self, source, ip, port, lo, hi):
        return any(first <= lo <= hi < end for first, end in self.cover.get((source, ip, port), ()))

    def read(self, name, sql, values, *, complete, usable=None):
        with self.lock:
            if complete:
                rows = self.db.execute(sql, values).fetchall()
                if usable is None or usable(rows):
                    self.metrics[f"snapshot_{name}_hit"] += 1
                    return rows
            self.metrics[f"snapshot_{name}_miss"] += 1
            return None

    def reverse(self, source, public_ip, port, at, lo, hi, dest_ip, dest_port, limit):
        if port in (None, "", 0, "0"):
            return None
        at, lo, hi = map(instant, (at, lo, hi))
        aggregates = """min(account) FILTER (WHERE account != ''),
            count(DISTINCT account) FILTER (WHERE account != ''),
            count(*) FILTER (WHERE started <= ? AND ended >= ?)""" if source == "iwan" else ""
        values = [at, *([at, at] if aggregates else []), source, public_ip, int(port), lo, hi]
        sql = """SELECT inner_ip, min(abs(date_diff('second', started, ?))) AS gap, count(*) AS hits"""
        sql += f", {aggregates}" if aggregates else ""
        sql += " FROM nat WHERE source=? AND public_ip=? AND public_port=? AND started BETWEEN ? AND ?"
        if dest_ip:
            sql += " AND dest_ip=?"
            values.append(dest_ip)
        if dest_port not in (None, "", 0, "0"):
            sql += " AND dest_port=?"
            values.append(int(dest_port))
        sql += " GROUP BY inner_ip ORDER BY gap, hits DESC LIMIT ?"

        def usable(rows):
            # The original source decides ties and the displayed representative account.
            return (not any(a[1:3] == b[1:3] for a, b in zip(rows, rows[1:]))
                    and (source != "iwan" or all(r[4] <= 1 for r in rows[:limit])))

        rows = self.read("nat", sql, [*values, limit + 1],
                         complete=self.complete(source, public_ip, int(port), lo, hi), usable=usable)
        if rows is None:
            return None
        return [tuple("" if v is None else v for v in row) for row in rows[:limit]]

    def carrier(self, ip, lo, hi):
        with self.lock:
            found = self.db.execute("""SELECT 1 FROM nat WHERE public_ip=? AND public_port>0
                AND started BETWEEN ? AND ? LIMIT 1""", (ip, instant(lo), instant(hi))).fetchone()
            self.metrics[f"snapshot_carrier_{'hit' if found else 'miss'}"] += 1
        return bool(found)

    def history(self, ip, lo, hi):
        lo, hi = map(instant, (lo, hi))
        start = next(bins(lo, lo))
        rows = self.read("history", """SELECT username, mac, ac, ap, status, ended FROM history
            WHERE ip=? AND bucket=? AND started<=? AND ended>=? ORDER BY ended DESC LIMIT 9""",
            (ip, start, hi, lo), complete=hi < start + BIN and self.complete("history", ip, 0, lo, hi),
            usable=unambiguous_order)
        if rows is None:
            return None
        return [row[:-1] for row in rows[:8]]

    def wireless(self, ip, lo, hi):
        lo, hi = map(instant, (lo, hi))
        rows = self.read("wireless", """SELECT username, mac, recorded FROM wireless
            WHERE ip=? AND recorded BETWEEN ? AND ? ORDER BY recorded LIMIT 501""",
            (ip, lo, hi), complete=self.complete("wireless", ip, 0, lo, hi), usable=unambiguous_order)
        if rows is None:
            return None
        return [(username, mac, date_string(ts)) for username, mac, ts in rows[:500]]

    def forward(self, source, keys, lo, hi, limit):
        lo, hi = map(instant, (lo, hi))
        complete = all(self.complete(source, key[0], key[1], lo, hi) for key in keys)
        tuples = ",".join(["(?, ?, ?, ?, ?)"] * len(keys))
        values = [part for src, sport, dst, dport, proto in keys
                  for part in (src, sport, dst, dport, 6 if proto == "TCP" else 17)]
        return self.read("forward", f"""SELECT public_ip, public_port, dest_ip, dest_port, protocol,
            inner_ip, account, started, ended FROM nat WHERE source=? AND started BETWEEN ? AND ?
            AND inner_ip != public_ip AND ended >= started
            AND (public_ip,public_port,dest_ip,dest_port,protocol) IN ({tuples}) LIMIT ?""",
            (source, lo, hi, *values, limit), complete=complete)


def unambiguous_order(rows):
    return not any(a[-1] == b[-1] and a[:-1] != b[:-1] for a, b in zip(rows, rows[1:]))


@contextmanager
def activate(snapshot):
    state = CURRENT.set(snapshot)
    try:
        yield
    finally:
        CURRENT.reset(state)


@contextmanager
def open_snapshot(path, day):
    if not path:
        yield None
        return
    snapshot = Snapshot(path, day)
    try:
        with activate(snapshot):
            yield snapshot
    finally:
        snapshot.close()


def prepare(path, day, alerts):
    if Path(path).exists():
        with open_snapshot(path, day):
            pass
        return {"snapshot_build_seconds": 0}
    started = time.monotonic()
    notes = build(path, day, alerts)
    return {**notes, "snapshot_build_seconds": round(time.monotonic() - started, 2)}
