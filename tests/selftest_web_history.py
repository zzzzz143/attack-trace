"""Offline regression for the Beijing daily view and local archive."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import main_orchestrator
import web_platform


def run() -> None:
    with TemporaryDirectory(prefix="history-test-") as root:
        base = Path(root)
        db = base / "state.db"
        reports = base / "reports"
        directory = reports / "inbound"
        directory.mkdir(parents=True)
        for name, at, subject in (
            ("archived", "2026-12-06 10:00:01", "192.0.2.10"),
            ("midnight", "2026-12-08 00:00:01", "192.0.2.20"),
            ("today", "2026-12-08 11:00:01", "192.0.2.30"),
        ):
            md = directory / f"{name}.md"
            md.write_text(f"# Test fixture {name}", encoding="utf-8")
            md.with_suffix(".md.json").write_text(json.dumps({
                "kind": "inbound", "subject": subject, "attacker": "198.51.100.80", "alert_time": at,
                "window": [at, at], "raw_alerts": [{"src_ip": "198.51.100.80", "dst_ip": subject,
                                                     "attack": "Web SQL injection", "time": at, "protocol": "TCP", "dst_port": 80}],
            }), encoding="utf-8")

        with closing(sqlite3.connect(db)) as conn:
            conn.executescript(main_orchestrator.SCHEMA)
            rows = [
                ("old_in", "2026-12-06", "198.51.100.80", 50100, "192.0.2.10", 80, "Web SQL injection", "INBOUND", "2026-12-06 10:00:01", str(directory / "archived.md")),
                ("later_out", "2026-12-07", "192.0.2.10", 50101, "198.51.100.80", 8443, "Controller beacon", "OUTBOUND", "2026-12-07 10:01:00", ""),
                ("boundary", "2026-12-07", "198.51.100.80", 50102, "192.0.2.20", 80, "Web SQL injection", "INBOUND", "2026-12-08 00:00:01", str(directory / "midnight.md")),
                ("same_day_out", "2026-12-07", "192.0.2.20", 50103, "198.51.100.80", 8443, "Controller beacon", "OUTBOUND", "2026-12-08 00:01:00", ""),
                ("today_in", "2026-12-08", "198.51.100.80", 50104, "192.0.2.30", 80, "Web SQL injection", "INBOUND", "2026-12-08 11:00:01", str(directory / "today.md")),
            ]
            conn.executemany("""INSERT INTO daily_events
              (fingerprint, alert_date, src_ip, src_port, dst_ip, dst_port, attack_name, direction, first_seen, last_seen,
               report_path, protocol, severity, action, event_count)
              VALUES (?,?,?,?,?,?,?,?,?,?,?,'TCP','HIGH','Permit & Logging',1)""",
                [(*row[:9], row[8], row[9]) for row in rows])
            conn.commit()

        with patch.dict(web_platform._STATE, {"report_dir": str(reports), "db_path": str(db)}), \
             patch.object(web_platform, "_yesterday", return_value="2026-12-07") as clock:
            web_platform.reload_index()
            with web_platform.app.test_client() as client:
                overview = client.get("/api/overview").json
                assert overview["alert_date"] == "2026-12-07" and overview["stats"]["db"]["total_events"] == 3
                assert [r["filename"] for r in overview["top_reports"]] == ["midnight.md"]
                assert overview["top_reports"][0]["alert_date"] == "2026-12-07"
                chains = client.get("/api/chains").json["items"]
                assert len(chains) == 1 and chains[0]["target_entity"] == "192.0.2.20", chains
                assert chains[0]["alert_date"] == "2026-12-07"
                archived = client.get("/api/reports?scope=history&from=2026-12-06&to=2026-12-08&q=192.0.2.10").json
                assert [r["filename"] for r in archived["items"]] == ["archived.md"]
                assert client.get("/api/reports?scope=history&from=2026-12-07").json["total"] == 0
                past = client.get("/api/history/events?q=192.0.2.10+sql&severity=HIGH").json
                assert past["total"] == 1 and past["items"][0]["report_id"] == "inbound/archived.md"
                assert client.get("/api/history/events?from=invalid-date").status_code == 400
                assert client.get("/api/report_detail?id=inbound/archived.md").json["markdown"] == "# Test fixture archived"
                assert client.get("/history").status_code == 200
                clock.return_value = "2026-12-08"
                assert client.get("/api/overview").json["top_reports"][0]["filename"] == "today.md"
                assert client.get("/api/history").json["reports"] == 2
    print("Daily date, midnight attribution, chain isolation and archive search passed.")


if __name__ == "__main__":
    run()
