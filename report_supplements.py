"""Persist deferred account report work and apply its verified coverage idempotently."""

from collections import defaultdict
import os
from pathlib import Path
from stat import S_IMODE
from tempfile import NamedTemporaryFile

import alert_aggregation as alerts
import utils


def register(conn, event, account, worker_id):
    conn.execute("""INSERT INTO alert_report_supplements (event_id,alert_date,account,worker_id,status)
        VALUES (?,?,?,?,'waiting') ON CONFLICT(event_id) DO NOTHING""",
        (event["fingerprint"], event["alert_date"], account, worker_id))


def _candidate(conn, waiting, paths, evidence_cache):
    remembered = conn.execute("SELECT report_path FROM account_reports WHERE account=? AND alert_date=?",
                              (waiting["account"], waiting["alert_date"])).fetchone()
    if remembered and remembered[0]:
        paths = [*paths, remembered[0]]
    remaining = conn.execute("SELECT alert_key,hits,covered FROM event_alerts WHERE event_id=? AND hits>covered",
                             (waiting["event_id"],)).fetchall()
    best = (0, None, {})
    for path in dict.fromkeys(paths):
        if path not in evidence_cache:
            data = alerts.report_evidence(path)
            evidence_cache[path] = data, alerts.verified_counts(data)
        data, verified = evidence_cache[path]
        if data.get("kind") != "outbound" or data.get("subject") != waiting["account"]:
            continue
        window = data.get("window")
        if (not isinstance(window, list) or len(window) != 2 or not all(isinstance(x, str) for x in window) or
                not window[0] <= waiting["last_seen"] <= window[1]):
            continue
        if (data.get("category") or "other") != (waiting["category"] or "other"):
            continue
        matching = {key: verified[key] for key, hits, paid in remaining if min(hits, verified[key]) > paid}
        advance = sum(min(hits, matching[key]) - paid for key, hits, paid in remaining if key in matching)
        if advance > best[0]:
            best = (advance, path, matching)
    return best[1:]


def _write_additions(path, rows):
    target = Path(path)
    original = target.read_text(encoding="utf-8")
    existing = set(original.splitlines())
    additions = []
    for row in rows:
        marker = f"<!-- alert-supplement:{row['event_id']} -->"
        if marker not in existing:
            label = utils.md_escape(row["attack_name"] or "告警")
            additions.append(f"{marker}\n- {row['last_seen']} · {label} · 已有同账号核验凭证覆盖 {row['credited']} 次。")
    if not additions:
        return
    temp = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n", dir=target.parent,
                                prefix=".report-supplement-", delete=False) as handle:
            temp = handle.name
            handle.write(original.rstrip() + "\n\n## 批后告警补充\n\n" + "\n".join(additions) + "\n")
        os.chmod(temp, S_IMODE(target.stat().st_mode))
        os.replace(temp, target)
    finally:
        if temp is not None and os.path.exists(temp):
            os.unlink(temp)


def _in_scope(row, only, categories, severities):
    return ((not only or row["event_id"] in only) and (not categories or (row["category"] or "other") in categories)
            and (not severities or (row["severity"] or "").upper() in severities))


def append_ready(conn, *, only=None, categories=None, severities=None):
    metrics = {"supplements_appended": 0, "supplements_write_failed": 0}
    paths = conn.execute("SELECT DISTINCT report_path FROM alert_report_supplements WHERE status='append'").fetchall()
    for path, in paths:
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute("""SELECT s.*,e.last_seen,e.attack_name,e.category,e.severity FROM alert_report_supplements s
                JOIN daily_events e ON e.fingerprint=s.event_id WHERE s.status='append' AND s.report_path=?
                ORDER BY e.last_seen,s.event_id""", (path,)).fetchall()
            rows = [row for row in rows if _in_scope(row, only, categories, severities)]
            if not rows:
                continue
            try:
                _write_additions(path, rows)
            except (OSError, UnicodeError):
                metrics["supplements_write_failed"] += len(rows)
                continue
            conn.executemany("UPDATE alert_report_supplements SET status='appended' WHERE event_id=?",
                             [(row["event_id"],) for row in rows])
            metrics["supplements_appended"] += len(rows)
    return metrics


def flush(conn, day, now, *, reports=(), worker_id="", only=None, categories=None, severities=None):
    metrics = {"supplements_covered_alerts": 0, "supplements_released": 0}
    by_account = defaultdict(list)
    for account, path in reports:
        if account and path:
            by_account[account].append(path)
    evidence_cache = {}
    only = set(only or ())
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        waiting = conn.execute("""SELECT s.*,e.last_seen,e.category,e.severity,e.state FROM alert_report_supplements s
            JOIN daily_events e ON e.fingerprint=s.event_id
            WHERE s.alert_date=? AND s.status='waiting' AND
              (s.worker_id=? OR NOT EXISTS (SELECT 1 FROM daily_events w WHERE w.worker=s.worker_id
                  AND w.state='running' AND w.lease_until>?))""", (day, worker_id, now)).fetchall()
        for item in waiting:
            if not _in_scope(item, only, categories, severities):
                continue
            event_id = item["event_id"]
            target, proof = _candidate(conn, item, by_account[item["account"]], evidence_cache)
            credit = 0
            if item["state"] == "pending" and target:
                credit = alerts.add_report(conn, target, proof, event_date=day,
                                           allowed=lambda row: row["event_id"] == event_id)[event_id]
            if credit:
                total, covered = alerts.refresh_group(conn, event_id)
                complete = covered == total
                conn.execute("""UPDATE daily_events SET state=?,is_processed=?,processed_at=?,analysis_kind=?,
                    report_path=?,note=?,attempts=0 WHERE fingerprint=?""",
                    ("done" if complete else "pending", int(complete), now if complete else None,
                     "related" if complete else None, target,
                     f"批后凭证覆盖 {covered}/{total} 次", event_id))
                conn.execute("""UPDATE alert_report_supplements SET status='append',report_path=?,credited=?
                    WHERE event_id=?""", (target, credit, event_id))
                metrics["supplements_covered_alerts"] += credit
            else:
                conn.execute("UPDATE alert_report_supplements SET status='retry' WHERE event_id=?", (event_id,))
                if item["state"] == "pending":
                    conn.execute("UPDATE daily_events SET note=? WHERE fingerprint=?",
                                 ("待补充报告缺少对应凭证，交回独立取证", event_id))
                    metrics["supplements_released"] += 1
    metrics.update(append_ready(conn, only=only, categories=categories, severities=severities))
    return metrics
