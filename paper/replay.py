"""Recompute de-identified counts from the project's existing local snapshot."""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from collections import Counter
from contextlib import closing
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import attack_chain
import web_platform


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=Path("state.db"))
    parser.add_argument("--reports", type=Path, default=Path("behavior_report"))
    args = parser.parse_args()
    with closing(sqlite3.connect(args.db.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        rows = [dict(row) for row in db.execute("SELECT * FROM daily_events")]
    stages = [attack_chain.map_attck_event(row) for row in rows]
    index = web_platform._build_index(args.reports, args.db)
    web_platform._STATE.update(index)
    with web_platform.app.test_client() as client:
        urls = ("/", "/api/overview", "/api/reports?tier=P0", "/api/reports?tactic=TA0007", "/api/chains",
                "/api/chains?tactic=TA0007")
        checks = {url: client.get(url).status_code for url in urls}
    assert all(status == 200 for status in checks.values()), checks
    counts = {
        "events": len(rows),
        "tactic_mapped": sum(bool(stage.tactic_id) for stage in stages),
        "technique_mapped": sum(bool(stage.technique_id) for stage in stages),
        "signature_classes": dict(sorted(Counter(stage.subkind for stage in stages).items())),
        "report_tiers": index["stats"]["by_tier"],
        "reports": len(index["reports"]),
        "chains": len(index["chains"]),
        "by_archetype": dict(sorted(Counter(chain["archetype"] for chain in index["chains"]).items())),
        "api_checks": checks,
    }
    print(json.dumps(counts, indent=2))


if __name__ == "__main__":
    main()
