"""Offline regressions for the member-level alert queue."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import alert_aggregation as a
import main_orchestrator as mo

DAY = "2026-11-02"
SRC = "192.0.2.10"
DST = "198.51.100.42"


def raw(port,t="09:00:00",count=1):
    return a.from_row([DAY+" "+t,SRC,port,DST,443,"TCP","fixture","HIGH","Permit",
                       "192.0.2.15","HTTPS","",count])


def groups(items,roles=None,leases=None,nat=None):
    return a.group_alerts(items,DAY,roles or {},leases or {},nat or {},
                          lambda *_:"OUTBOUND",lambda *_:"intrusion")


def report(folder,name,items):
    p=folder/name
    p.write_text("fixture",encoding="utf-8")
    p.with_suffix(".md.json").write_text(json.dumps({"raw_alerts":[a.raw_dictionary(x) for x in items]}),encoding="utf-8")
    return str(p)


def state(conn,id):
    return tuple(conn.execute("SELECT state,event_count,covered_count FROM daily_events WHERE fingerprint=?",(id,)).fetchone())


def fixed_asset_dispatch():
    beginning, end = DAY+" 08:00:00", DAY+" 12:00:00"
    roles = {ip: {"stable": [(beginning, end, "fixture")]} for ip in (SRC, DST)}
    roles[DST]["shared"] = [(DAY+" 11:00:00", end, "conflict fixture")]

    def job(folder, fingerprint, kind, source, target, first="09:00:00", last="09:05:00", mode="stable"):
        return {"event": {"fingerprint": fingerprint, "alert_date": DAY,
                           "src_ip": source, "dst_ip": target, "src_port": 51000, "dst_port": 443,
                           "first_seen": DAY+" "+first, "last_seen": DAY+" "+last,
                           "tracked": True, "identity_mode": mode, "identity_scope": "stable-test",
                           "identity_port": 51001 if mode == "nat" else 0},
                "kind": kind, "report_dir": str(folder)}

    with TemporaryDirectory() as folder:
        incoming = job(folder, "incoming", "inbound", DST, SRC, mode="unknown")
        outgoing = job(folder, "outgoing", "outbound", SRC, DST, last="09:20:00")
        nat = job(folder, "nat", "outbound", SRC, DST, mode="nat")
        lease = job(folder, "lease", "outbound", SRC, DST, mode="lease")
        conflict = job(folder, "conflict", "inbound", SRC, DST)
        outside = job(folder, "outside", "inbound", DST, SRC, first="07:00:00")
        jobs = [incoming, outgoing, nat, lease, conflict, outside]
        with (patch.object(mo.utils, "single_host_class", return_value=2),
              patch.object(mo.utils, "is_guest_nat", return_value=False),
              patch.object(mo.utils, "ip_verdict", return_value={"shared": False})):
            assets = mo.prepare_fixed_assets(jobs, roles)
        assert len(assets) == 1 and incoming["fixed_asset"] is outgoing["fixed_asset"]
        assert all("fixed_asset" not in item for item in jobs[2:])

        def fake_inbound(_source, _time, _target, *, fixed_device_trace, report_path, **_kwargs):
            trace = fixed_device_trace(mo.parse_ts(beginning), mo.parse_ts(end))
            assert trace["mac"] == "00:11:22:33:44:55"
            trace["note"] = "private report change"
            return {"report_path": report_path}

        seen = DAY+" 09:01:00"
        sample = {"mac": "00:11:22:33:44:55", "mac_observed_at": seen, "arp_time": seen}
        with (patch.object(a, "load_roles", return_value=roles),
              patch.object(mo.config, "DEVICE_DB", "test"),
              patch.object(mo.utils, "identity_by_ip", return_value=None) as account,
              patch.object(mo.utils, "device_trace", return_value=sample.copy()) as device,
              patch.object(mo.utils, "nat_atoms", side_effect=AssertionError("fixed asset queried NAT")),
              patch.object(mo, "connect_readonly", side_effect=lambda: mo.connect_state(":memory:")),
              patch.object(mo, "analyze_inbound", side_effect=fake_inbound),
              patch.object(mo, "_write_unresolved") as write,
              ThreadPoolExecutor(max_workers=2) as pool):
            in_receipt, out_receipt = pool.map(mo.run_job, [incoming, outgoing])
            assert in_receipt["kind"] == "inbound" and out_receipt["kind"] == "device_only"
            assert in_receipt["report_path"] != out_receipt["report_path"]
            assert account.call_args.kwargs["at"] == DAY+" 09:20:00"
            assert device.call_count == 1 and assets[0].reuses == 1
            assert write.call_args.kwargs["device"].get("note") is None
            assets[0].trace_device(mo.parse_ts(DAY+" 10:00:00"), mo.parse_ts(end))
            assert device.call_count == 2, "a later window reused an out-of-window MAC"

        with patch.object(mo.utils, "resolve_identity", side_effect=RuntimeError("NAT entry reached")) as resolver:
            try:
                mo.run_job(nat)
            except RuntimeError as exc:
                assert str(exc) == "NAT entry reached"
            assert resolver.call_args.args[1] == 51001
            assert resolver.call_args.kwargs == {"at": nat["event"]["last_seen"], "dest_ip": DST, "force_nat": True}


def main():
    fixed_asset_dispatch()
    stable={SRC:{"stable":[[DAY+" 08:00:00",DAY+" 12:00:00","test"]]}}
    first=raw(50000)
    later=raw(50001,"09:00:32")
    assert len(groups([first,later],stable))==1
    assert len(groups([first,later]))==2
    same_port=raw(50000,"10:00:00")
    shared={SRC:{"shared":[[DAY+" 08:00:00",DAY+" 12:00:00","test"]]}}
    assert len(groups([first,same_port],shared))==2
    same_session=raw(50000,"09:00:09")
    natural={first.relationship:[
        (DAY+" 09:00:00",DAY+" 09:01:00","binding-one"),
        (DAY+" 10:00:00",DAY+" 10:01:00","binding-two"),
    ]}
    pool=groups([first,same_session,same_port],shared,nat=natural)
    assert sorted(ev["event_count"] for ev in pool)==[1,2]
    leases={SRC:[(DAY+" 08:00:00",DAY+" 09:30:00","lease-A"),
                 (DAY+" 09:30:01",DAY+" 11:00:00","lease-B")]}
    assert sorted(ev["event_count"] for ev in groups([first,later,same_port],leases=leases))==[1,2]
    assert len(groups([first]*2,shared))==1

    calls=[]
    def broken(sql):
        calls.append(sql)
        raise OSError("fixture disconnected")
    try:
        a.fetch_alerts(DAY+" 00:00:00",DAY+" 00:05:00",broken,"1")
        raise AssertionError("connection failure hid its error")
    except a.PullIncomplete:
        assert calls
    assert a.fetch_alerts(DAY+" 00:00:00",DAY+" 00:05:00",lambda _: [],"1")==[]

    items=[raw(50100+i,f"09:00:{i:02}") for i in range(8)]+[raw(60000,"09:01:00",2)]
    pooled=groups(items,stable)[0]
    with TemporaryDirectory() as folder, closing(mo.connect_state(":memory:")) as conn:
        p=Path(folder)
        assert mo.store_events(conn,[pooled])==1
        first_job=mo.claim(conn,DAY,1,"worker-A")[0]
        p1=report(p,"part.md",items[:8])
        assert mo.settle(conn,first_job,{"kind":"outbound","report_path":p1})==8
        assert state(conn,pooled["fingerprint"])==("pending",10,8)
        assert mo._purge_stale(conn,DAY,[])==0
        left=mo.claim(conn,DAY,1,"worker-B")[0]
        assert left["event_count"]==2
        assert mo.settle(conn,first_job,{"kind":"outbound","report_path":p1})==-1
        p2=report(p,"single.md",[items[-1]])
        assert mo.settle(conn,left,{"kind":"outbound","report_path":p2})==1
        assert state(conn,pooled["fingerprint"])==("pending",10,9)
        p3=report(p,"same-observation.md",[items[-1]])
        third=mo.claim(conn,DAY,1,"worker-C")[0]
        assert third["event_count"]==1
        assert mo.settle(conn,third,{"kind":"outbound","report_path":p3})==0
        assert state(conn,pooled["fingerprint"])==("pending",10,9)
        last=mo.claim(conn,DAY,1,"worker-D")[0]
        p4=report(p,"two-instances.md",[items[-1],items[-1]])
        assert mo.settle(conn,last,{"kind":"outbound","report_path":p4})==1
        assert state(conn,pooled["fingerprint"])==("done",10,10)
        mo.store_events(conn,[pooled])
        assert state(conn,pooled["fingerprint"])==("done",10,10)

    with closing(mo.connect_state(":memory:")) as conn:
        unowned=groups([first])[0]
        owned=groups([first],leases=leases)[0]
        mo.store_events(conn,[unowned])
        mo.store_events(conn,[owned])
        assert state(conn,owned["fingerprint"])==("pending",1,0)
        assert conn.execute("SELECT count(*) FROM event_alerts").fetchone()[0]==1
        assert conn.execute("SELECT count(*) FROM daily_events").fetchone()[0]==1
    print("Fixed asset reuse, alert grouping, leases, partial evidence and retries passed.")


if __name__=="__main__":
    main()
