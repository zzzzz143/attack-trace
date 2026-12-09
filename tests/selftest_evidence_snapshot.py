"""Offline checks for complete slices, exact NAT keys and cross-day sessions."""

from datetime import datetime, timedelta
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import alert_aggregation as aggregation
import evidence_snapshot as evidence
import utils


DAY = "2026-11-02"
AT = datetime.fromisoformat(DAY + " 00:00:04")
OUTER = "198.51.100.20"
TARGET = "203.0.113.5"
INNER = "100.64.0.7"
OTHER = "100.64.0.8"


def main():
    alert = aggregation.from_row([str(AT), OUTER, 51000, TARGET, 443, "TCP", "fixture", "HIGH",
                                   "Permit", "192.0.2.1", "HTTPS", "", 1])
    rows = [
        [OUTER, "51000", TARGET, "443", "6", INNER, "fixture-owner", str(AT), str(AT + timedelta(seconds=5))],
        [OUTER, "51000", "203.0.113.6", "443", "17", OTHER, "", str(AT - timedelta(seconds=1)), str(AT)],
    ]

    def fake_ch(sql, timeout):
        dates = re.findall(r"'(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)'", sql)
        lo, hi = dates[:2]
        if "iwan_flow" in sql:
            return [row for row in rows if lo <= row[7] < hi]
        assert "nat_logs" in sql or "syslog_wlan_data" in sql
        return []

    def fake_maria(callback, default, timeout):
        class Cursor:
            def execute(self, sql, params):
                self.params = params

            def fetchall(self):
                if INNER in self.params:
                    return [(INNER, "fixture-owner", "00:11:22:33:44:55", None, None, "1",
                             AT - timedelta(hours=1), AT + timedelta(minutes=15))]
                return []

        return callback(Cursor())

    with TemporaryDirectory() as dir:
        path = Path(dir) / "fixture.duckdb"
        with patch.object(utils, "ch", side_effect=fake_ch), patch.object(utils, "maria_soft", side_effect=fake_maria):
            assert evidence.build(path, DAY, [alert], workers=2)["snapshot_failed_batches"] == 0
        with evidence.open_snapshot(path, DAY) as snapshot:
            first, last = AT - timedelta(seconds=5), AT + timedelta(seconds=5)
            assert snapshot.complete("edge", OUTER, 51000, first, last)
            assert snapshot.forward("edge", [alert.relationship], first, last, 10) == []
            assert snapshot.forward("iwan", [alert.relationship], first, last, 10)[0][5] == INNER
            assert snapshot.forward("iwan", [(OUTER, 51000, TARGET, 443, "UDP")], first, last, 10) == []
            assert snapshot.history(INNER, AT, AT)[0][0] == "fixture-owner"
            assert snapshot.wireless(INNER, AT - timedelta(minutes=25), AT + timedelta(minutes=25)) == []
            assert snapshot.wireless("100.64.0.50", first, last) is None
            with patch.object(utils, "ch_soft", side_effect=AssertionError("unexpected remote query")):
                assert utils.nat_atoms(OUTER, 51000, AT, dest_ip=TARGET, window_sec=5)[0]["cgnat_ip"] == INNER
                assert {r["cgnat_ip"] for r in utils.nat_atoms(OUTER, 51000, AT, window_sec=5)} == {INNER, OTHER}
            with patch.object(utils, "ch_soft", return_value=[]) as remote:
                assert utils.nat_atoms(OUTER, 51000, AT, dest_ip=TARGET, window_sec=1800) == []
                assert remote.call_count == 2
        try:
            with evidence.open_snapshot(path, "2026-11-03"):
                raise AssertionError("wrong day accepted")
        except ValueError:
            pass

    start = next(evidence.bins(AT, AT))
    with patch.object(evidence, "ROW_LIMIT", 1):
        chunks = list(evidence.collect("edge", lambda _, keys: [1, 2] if len(keys) > 1 else [],
                                       {start: {(OUTER, 51000), (OUTER, 51001)}}, workers=1))
        assert sum(len(result) for result, _ in chunks) == 2
        missed = list(evidence.collect("edge", lambda *_: [1, 2], {start: {(OUTER, 51000)}}, workers=1))
        assert missed == [([], 1)]
        failed = list(evidence.collect("edge", lambda *_: None, {start: {(OUTER, 51000)}}, workers=1))
        assert failed == [([], 1)]
    print("DuckDB snapshot coverage, five-tuples, cross-day auth and remote fallback passed.")


if __name__ == "__main__":
    main()
