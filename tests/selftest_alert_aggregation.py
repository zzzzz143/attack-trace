"""Offline regressions for the member-level alert queue."""
from collections import Counter
from contextlib import closing
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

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


def main():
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
    print("Alert grouping, lease changes, partial evidence, retries and repeated log lines passed.")


if __name__=="__main__":
    main()
