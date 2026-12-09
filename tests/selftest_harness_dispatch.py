"""Offline regression test for the Harness ticket dispatch and fallback."""

import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import config
from dsh_integration.harness_bridge import SocDeepSeekHarnessRunner
from super_agent.store import SuperAgentStore
from super_agent.watchdog import OutOfLoopWatchdog
from super_agent.worker import TicketWorker


def main() -> None:
    with tempfile.TemporaryDirectory() as directory:
        store = SuperAgentStore(Path(directory) / "tickets.db")
        worker = TicketWorker(store, OutOfLoopWatchdog(store))
        baseline = {"markdown": "现有证据不足以确认归属。", "tier": "P2", "priority_score": 40}
        with (
            patch.object(config, "SA_WORKER_BACKEND", "harness"),
            patch.dict(os.environ, {"DEEPSEEK_API_KEY": "offline-test-value"}),
            patch.object(worker, "_run_policy_react", return_value=baseline) as policy,
            patch.object(worker, "_run_llm_react") as direct,
            patch.object(SocDeepSeekHarnessRunner, "review_evidence", return_value="建议补充认证回执。") as review,
        ):
            ticket, _ = store.create_or_update_ticket(entity_key="case:review", title="离线取证复核")
            result = worker.run_ticket(ticket["ticket_id"])
            assert result["engine"] == "deepseek_harness" and result["watchdog"]["passed"]
            assert baseline["markdown"] in result["ticket"]["summary_md"]
            assert "建议补充认证回执" in result["ticket"]["summary_md"]
            policy.assert_called_once()
            direct.assert_not_called()
            assert review.call_args.kwargs["session_id"] == ticket["ticket_id"]

            review.side_effect = TimeoutError("offline fallback")
            retry, _ = store.create_or_update_ticket(entity_key="case:fallback", title="离线回退验证")
            result = worker.run_ticket(retry["ticket_id"])
            assert result["engine"] == "autonomous_policy" and result["watchdog"]["passed"]
            assert result["ticket"]["summary_md"] == baseline["markdown"]

    print("Harness dispatch, evidence preservation, watchdog and policy fallback passed.")


if __name__ == "__main__":
    main()
