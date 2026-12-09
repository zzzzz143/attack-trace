"""Offline regressions for receipt-based coverage, deferred appends and NAT time bounds."""

from contextlib import closing
from pathlib import Path
import json
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import alert_aggregation as a
import main_orchestrator as mo
import report_supplements as supplements
import utils
from selftest_alert_aggregation import DAY, groups, raw, state


def write_report(path, display, verified, *, account="fixture-account"):
    path.write_text("# fixture\n", encoding="utf-8")
    path.with_suffix(".md.json").write_text(json.dumps({
        "kind": "outbound", "subject": account, "category": "intrusion",
        "window": [DAY + " 08:00:00", DAY + " 12:00:00"],
        "raw_alerts": [a.raw_dictionary(alert) for alert in display],
        "coverage_receipts": dict(a.count_alert_rows(a.raw_dictionary(alert) for alert in verified)),
    }), encoding="utf-8")
    return str(path)


def deferred_report_test(folder):
    first = raw(51000, count=3)
    waiting = raw(51001, count=2)
    alone = raw(51002, count=1)
    events = groups([first, waiting, alone])
    account = "fixture-account"
    with closing(mo.connect_state(":memory:")) as db:
        mo.store_events(db, events)
        task_by_fp = {job["fingerprint"]: job for job in mo.claim(db, DAY, 3, "fixture-worker")}
        lead, supplement, unmatched = (task_by_fp[event["fingerprint"]] for event in events)
        mocked = {"identity": {"username": account}, "outcome": "attributed"}
        with mo._build_lock(account, DAY), patch.object(utils, "resolve_identity", return_value=mocked):
            for event in (supplement, unmatched):
                receipt = mo.run_job({"event": event, "kind": "outbound", "report_dir": str(folder)})
                assert receipt["kind"] == "deferred"
                assert mo.settle(db, event, receipt) == 0
        assert not mo.claim(db, DAY, 2, "competing-worker")
        path = write_report(folder / "main.md", [alone], [first, first, first, waiting, waiting])
        assert mo.settle(db, lead, {"kind": "outbound", "report_path": path}) == 3
        assert state(db, lead["fingerprint"]) == ("done", 3, 3)
        assert state(db, supplement["fingerprint"]) == ("pending", 2, 0)
        assert state(db, unmatched["fingerprint"]) == ("pending", 1, 0)

        with patch.object(supplements, "_write_additions", side_effect=OSError("fixture file lock")):
            first_flush = supplements.flush(db, DAY, DAY + " 12:00:00", worker_id="fixture-worker", reports=[(account, path)])
        assert first_flush == {"supplements_covered_alerts": 2, "supplements_released": 1,
                               "supplements_appended": 0, "supplements_write_failed": 1}
        assert state(db, supplement["fingerprint"]) == ("done", 2, 2)
        assert state(db, unmatched["fingerprint"]) == ("pending", 1, 0)
        assert supplements.flush(db, DAY, DAY + " 12:01:00")["supplements_appended"] == 1
        db.execute("UPDATE alert_report_supplements SET status='append' WHERE event_id=?", (supplement["fingerprint"],))
        db.commit()
        assert supplements.flush(db, DAY, DAY + " 12:02:00")["supplements_covered_alerts"] == 0
        assert Path(path).read_text(encoding="utf-8").count("alert-supplement:") == 1
        retry = mo.claim(db, DAY, 1, "retry-worker")[0]
        assert retry["fingerprint"] == unmatched["fingerprint"] and retry["supplement_released"]
        assert retry["attempts"] == 1, "waiting must not consume an independent investigation attempt"


def receipt_count_test(folder):
    alert = raw(55001)
    data = {"kind": "outbound", "raw_alerts": [a.raw_dictionary(alert)],
            "alerts_detail": [a.raw_dictionary(alert)] * 3}
    p = folder / "legacy.md"
    p.write_text("fixture")
    side = p.with_suffix(".md.json")
    side.write_text(json.dumps(data))
    assert a.reported_alerts(p)[alert.key] == 3
    data["coverage_receipts"] = {}
    side.write_text(json.dumps(data))
    assert not a.reported_alerts(p)


def time_boundary_test():
    ip, dest, port = "192.0.2.8", "203.0.113.31", 51300
    point = utils.NatLogPoint("2026-12-31 23:59:58", dest, 443, 12, 6)
    index = {(ip, port): [point]}
    for time in ("2026-12-31 23:59:48", "2027-01-01 00:00:15"):
        assert utils.alert_in_window(time, ip, port, dest, 443, index, protocol="TCP")
    for time in ("2026-12-31 23:59:47", "2027-01-01 00:00:16"):
        assert not utils.alert_in_window(time, ip, port, dest, 443, index, protocol="TCP")
    assert not utils.alert_in_window(point.time, ip, port, dest, 443, index, protocol="UDP")
    assert not utils.alert_in_window(point.time, ip, port, dest, 444, index, protocol="TCP")

    def source(sql, **kwargs):
        if "FROM logs_db.nat_logs" in sql:
            assert "protocol_number" in sql
            return [[ip, str(port), dest, "443", point.time, "100.64.0.7", "6"]]
        assert "protocol" in sql
        return [[ip, str(port), dest, "443", "2027-01-01 00:00:20", "2027-01-01 00:00:30", "100.64.0.7", "17"]]

    with patch.object(utils, "ch_soft", side_effect=source), patch.object(utils.config, "NAT_MATCH_TOLERANCE", 12):
        built = utils.nat_intervals(["100.64.0.7"], "2026-12-31 23:59:00", "2027-01-01 00:01:00")
    assert utils.alert_in_window("2027-01-01 00:00:15", ip, port, dest, 443, built, protocol="TCP")
    assert utils.alert_in_window("2027-01-01 00:00:25", ip, port, dest, 443, built, protocol="UDP")
    assert not utils.alert_in_window("2027-01-01 00:00:16", ip, port, dest, 443, built, protocol="TCP")


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        folder = Path(directory)
        deferred_report_test(folder)
        receipt_count_test(folder)
    time_boundary_test()
    print("Independent receipts, nonblocking deferred work, retry and NAT boundary parity passed.")
