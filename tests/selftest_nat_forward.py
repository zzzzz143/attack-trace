"""Offline coverage for strict forward NAT matches and partial queue settlement."""

from contextlib import closing
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import alert_aggregation as aggregation
import main_orchestrator as orchestrator
import nat_forward as forward
from selftest_alert_aggregation import DAY, groups, raw, report, state


def main():
    start = orchestrator.parse_ts(DAY + " 09:00:00")
    end = orchestrator.parse_ts(DAY + " 09:03:00")
    first, second = raw(50001), raw(50002, "09:00:15", 2)
    matched = raw(50003, "09:00:20")
    third = raw(50003, "09:00:30")
    account = "fixture-account"
    inner = "100.64.0.1"

    def flow(alert, ip=inner, protocol="6"):
        return [alert.src_ip, str(alert.src_port), alert.dst_ip, str(alert.dst_port), protocol,
                ip, "", alert.time, alert.time]

    lives = [{"ip": inner, "cgnat": True, "start": str(start), "end": str(end)}]
    with (patch.object(forward.utils, "user_ip_lifecycles", return_value=lives),
          patch.object(forward.utils, "identity_by_ip", return_value={"username": account}),
          patch.object(forward.utils, "ch", side_effect=[
              [flow(first), flow(second, protocol="17"), flow(matched), flow(third)],
              [flow(first, "100.64.0.2"), flow(third, "100.64.0.2")],
          ])):
        proofs = forward.matching_identities(account, [first, second, matched, third], start, end)
        assert list(proofs) == [matched.key], "only an exact and unambiguous five-tuple should match"

    gateway_flow = flow(matched)
    gateway_flow[-3:] = [account, DAY + " 09:00:10", DAY + " 09:00:30"]
    with (patch.object(forward.utils, "user_ip_lifecycles", return_value=[]),
          patch.object(forward.utils, "identity_by_ip", return_value=None),
          patch.object(forward.utils, "ch", side_effect=[[gateway_flow], []])):
        gateway = forward.matching_identities(account, [matched], start, end, gateway_account=True)
        assert gateway[matched.key][2] == {"username": account, "source": "iwan_flow"}

    shared = {first.src_ip: {"shared": [(str(start), str(end), "fixture")]}}
    events = groups([first, second, matched], shared)
    with TemporaryDirectory() as directory:
        path = Path(directory)
        db = path / "state.db"
        with closing(orchestrator.connect_state(str(db))) as conn:
            orchestrator.store_events(conn, events)
            anchor = orchestrator.claim(conn, DAY, 1, "worker", only=[events[0]["fingerprint"]])[0]
            assert anchor["anchor_alert_key"] == first.key
            search = forward.ForwardNatSearch(db, "worker")
            with patch.object(forward, "matching_identities", return_value=proofs) as match, search:
                search.offer(account, anchor)
                search.offer(account, anchor)
            assert match.call_count == 1
            assert search.identity_for({"anchor_alert_key": matched.key})["cgnat_ip"] == inner
            assert search.identity_for({"anchor_alert_key": second.key}) is None

            no_evidence = {"forward_account": account, "report_path": report(path, "none.md", [first])}
            assert orchestrator.settle_forward(conn, anchor, no_evidence, search) == 0
            wrong_account = {"forward_account": "someone-else", "report_path": report(path, "wrong.md", [matched])}
            assert orchestrator.settle_forward(conn, anchor, wrong_account, search) == 0
            receipt = {"forward_account": account, "report_path": report(path, "with.md", [matched, second])}
            assert orchestrator.settle_forward(conn, anchor, receipt, search) == 1
            assert orchestrator.settle_forward(conn, anchor, receipt, search) == 0
            assert state(conn, events[1]["fingerprint"]) == ("pending", 2, 0)
            assert state(conn, events[2]["fingerprint"]) == ("done", 1, 1)
    print("Forward NAT matching, competing flows, per-scope deduplication and exact alert settlement passed.")


if __name__ == "__main__":
    main()
