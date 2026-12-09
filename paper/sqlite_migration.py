"""Reproduce the offline migration with a fresh, synthetic SQLite log source."""
from __future__ import annotations

import json
import os
import sqlite3
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import attack_chain
import config
from super_agent import env_chat_agent as env
from super_agent import environment


def run() -> dict:
    # Fixture columns intentionally differ from the production state schema.
    field_mapping = {
        "record": "fingerprint", "observed": "last_seen", "origin": "src_ip", "origin_service": "src_port",
        "peer": "dst_ip", "peer_service": "dst_port", "flow": "direction", "detector_note": "attack_name",
        "decision": "action", "transport": "protocol",
    }
    fixture = [
        ("a1", "10:01:00", "198.51.100.10", 42001, "192.0.2.10", 443, "INBOUND", "远程执行任意代码告警"),
        ("a2", "10:05:00", "192.0.2.10", 42002, "203.0.113.20", 8443, "OUTBOUND", "Controller beacon"),
        ("a3", "10:06:00", "192.0.2.10", 42003, "203.0.113.20", 443, "OUTBOUND", "Vendor anomaly"),
        ("b1", "10:01:00", "192.0.2.11", 42004, "203.0.113.20", 8443, "OUTBOUND", "Controller beacon"),
        ("b2", "10:05:00", "198.51.100.10", 42005, "192.0.2.11", 443, "INBOUND", "Remote code execution"),
    ]
    with TemporaryDirectory(prefix="soc-migration-") as directory:
        root = Path(directory)
        source = root / "telemetry.db"
        registry = root / "registry.json"
        profile = root / "profile.json"
        fixture_table = f"journal_{uuid4().hex[:8]}"
        with sqlite3.connect(source) as db:
            db.execute(f"CREATE TABLE {fixture_table} ({', '.join(name + ' TEXT' for name in field_mapping)})")
            db.executemany(f"INSERT INTO {fixture_table} VALUES (?,?,?,?,?,?,?,?,?,?)", [
                (record, f"2026-01-01 {clock}", *flow, "Permit & Logging", "TCP")
                for record, clock, *flow in fixture
            ])
        db.close()
        before = source.read_bytes()

        with (patch.dict(os.environ, clear=True), patch.object(config, "BASE_DIR", root),
              patch.multiple(config, CH_URL="", CH2_URL="", DB_HOST=""),
              patch.object(env, "DATASOURCES_FILE", registry), patch.object(environment, "DEFAULT_PROFILE_PATH", profile),
              patch("socket.socket.connect", side_effect=AssertionError("Offline experiment attempted a network connection")) as connect):
            discovered = env.env_tool_discover_endpoints()
            reachable = [item for item in discovered.data["endpoints"] if item["connectivity"] == "REACHABLE"]
            assert discovered.ok and len(reachable) == 1 and reachable[0]["driver"] == "sqlite"
            alias = "migration_logs"
            registered = env.env_tool_register_datasource(alias, reachable[0]["driver"], reachable[0]["endpoint"])
            assert registered.ok, registered.summary

            tables = env.env_tool_list_tables(alias)
            assert tables.ok and len(tables.data[alias]) == 1
            table = tables.data[alias][0]["table"]
            assert table == fixture_table
            schema = env.env_tool_inspect_schema(alias, table)
            assert schema.ok and len(schema.data["sample_rows"]) == 2
            assert set(field_mapping) == {column["name"] for column in schema.data["columns"]}

            # The experiment supplies the operator-confirmed field mapping after schema inspection.
            role = {"source": alias, "table": table, "fields": field_mapping}
            assert env.env_tool_save_mapping(network_name="Synthetic SQLite fixture", discovered_roles={"alerts": role}).ok
            saved = json.loads(profile.read_text(encoding="utf-8"))["recommended_adapters"]["alerts"]
            assert saved == role and alias in json.loads(registry.read_text(encoding="utf-8"))

            fields = saved["fields"]
            query = f"SELECT {', '.join(fields)} FROM {saved['table']} LIMIT 10"
            probe = env.env_tool_readonly_sql_probe(saved["source"], query)
            assert probe.ok and connect.call_count == 0
            rows = [dict(zip(fields.values(), row, strict=True)) for row in probe.data["rows"]]
            chains, by_event = attack_chain.correlate_events(rows)
            assert len(rows) == 5 and len(chains) == 1
            assert chains[0]["archetype"] == "compromise_closed_loop"
            assert {row["fingerprint"] for row in chains[0]["timeline"]} == {"a1", "a2"}
            assert not by_event["a3"]["attck_tactic"] and not by_event["a3"]["chain_id"]
            assert all(not by_event[key]["chain_id"] for key in ("b1", "b2"))

        assert source.read_bytes() == before
    return {"reachable_sqlite_sources": len(reachable), "tables": len(tables.data[alias]),
            "columns": len(fields), "rows_read": len(rows), "mapping_reloaded": True, "chains": len(chains),
            "unmapped_alerts": 1, "reversed_sequence_chains": 0, "external_connections": 0,
            "source_bytes_unchanged": True}


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
