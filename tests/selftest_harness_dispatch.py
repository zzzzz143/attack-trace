"""Offline regression test for the Harness ticket dispatch and fallback."""

import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import config
import web_platform
from dsh_integration.harness_bridge import SocDeepSeekHarnessRunner
from super_agent.store import SuperAgentStore
from super_agent.watchdog import OutOfLoopWatchdog
from super_agent.worker import RUNTIME_LLM_CONFIG, TicketWorker


def main() -> None:
    with tempfile.TemporaryDirectory() as directory:
        store = SuperAgentStore(Path(directory) / "tickets.db")
        worker = TicketWorker(store, OutOfLoopWatchdog(store))
        baseline = {"markdown": "现有证据不足以确认归属。", "tier": "P2", "priority_score": 40}
        with (
            patch.object(config, "SA_WORKER_BACKEND", "harness"),
            patch.dict(os.environ, {"DEEPSEEK_API_KEY": "offline-test-value"}),
            patch.dict(RUNTIME_LLM_CONFIG, {"api_key": ""}),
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
            assert not review.call_args.kwargs["openai_compatible"]

            review.side_effect = TimeoutError("offline fallback")
            retry, _ = store.create_or_update_ticket(entity_key="case:fallback", title="离线回退验证")
            result = worker.run_ticket(retry["ticket_id"])
            assert result["engine"] == "autonomous_policy" and result["watchdog"]["passed"]
            assert result["ticket"]["summary_md"] == baseline["markdown"]

            review.side_effect = None
            with patch.dict(os.environ, {"DEEPSEEK_API_KEY": ""}), web_platform.app.test_client() as client:
                response = client.post("/api/sa/llm_config", json={
                    "base_url": "https://gateway.example.invalid/v1", "model": "gateway-demo",
                    "api_key": "local-stub-credential",
                })
                assert response.status_code == 200
                assert "OpenAI 兼容网关" in response.json["llm"]["engine_mode"]
                assert b"local-stub-credential" not in response.data
                case, _ = store.create_or_update_ticket(entity_key="case:gui", title="网页模型配置验证")
                result = worker.run_ticket(case["ticket_id"])
                assert result["engine"] == "deepseek_harness"
                assert review.call_args.kwargs["openai_compatible"]
                client.post("/api/sa/llm_config", json={"base_url": "https://other.example.invalid/v1"})
                assert not RUNTIME_LLM_CONFIG["api_key"]

    print("Native and web-configured Harness dispatch, watchdog, key isolation and policy fallback passed.")


if __name__ == "__main__":
    main()
