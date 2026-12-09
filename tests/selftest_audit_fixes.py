# -*- coding: utf-8 -*-
"""针对五项正确性核查修复的离线回归自测（不连外部数据库）。"""
from __future__ import annotations

import os
import sqlite3
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
os.chdir(ROOT)
sys.path.insert(0, str(ROOT))

import config  # noqa: E402
import utils  # noqa: E402
import main_orchestrator as mo  # noqa: E402
import analyze_outbound as ao  # noqa: E402
import analyze_inbound as ai  # noqa: E402
from tests import check_marking as cm  # noqa: E402


def check(label: str, cond: bool, detail: str = "") -> bool:
    print(f"  [{'OK' if cond else '×'}] {label}" + (f" ({detail})" if detail and not cond else ""))
    return cond


ok = True

print("1) _cgnat_egresses 纳入 nat_logs 独占出口（210.45.118.x / 218.104.71.166），排除单机冲突 IP")
saved_ch = mo.ch_soft
mo.ch_soft = lambda *a, **k: [["222.195.81.54"]]
try:
    eg = mo._cgnat_egresses("2026-11-02 00:00:00", "2026-11-03 00:00:00")
    ok &= check("包含 iwan_flow 出口 222.195.81.54", "222.195.81.54" in eg)
    ok &= check("包含 eduroam 出口 210.45.118.14", "210.45.118.14" in eg)
    ok &= check("包含联通边界出口 218.104.71.166", "218.104.71.166" in eg)
    ok &= check("排除清单第 2 类单台主机 222.195.81.225", "222.195.81.225" not in eg)
finally:
    mo.ch_soft = saved_ch

print("2) nat_intervals 合并 iwan_flow 与 nat_logs，且按 own_windows 过滤")
saved_u_ch = utils.ch_soft


def fake_ch_nat(sql: str, *a, **k):
    if "FROM logs_db.iwan_flow" in sql:
        return [
            ["222.195.81.49", "40001", "8.8.8.8", "53", "2026-11-02 10:00:00", "2026-11-02 10:05:00", "100.64.1.2"],
            ["222.195.81.49", "40002", "8.8.8.8", "53", "2026-11-02 15:00:00", "2026-11-02 15:05:00", "100.64.1.2"],
        ]
    if "FROM logs_db.nat_logs" in sql:
        return [
            ["210.45.118.14", "59373", "109.244.227.99", "8081", "2026-11-02 12:14:06", "100.65.29.125"],
        ]
    return []


utils.ch_soft = fake_ch_nat
try:
    idx = utils.nat_intervals(
        ["100.64.1.2", "100.65.29.125"],
        "2026-11-02 06:00:00",
        "2026-11-02 18:00:00",
        windows=[
            ("100.64.1.2", "2026-11-02 09:00:00", "2026-11-02 11:00:00"),
            ("100.65.29.125", "2026-11-02 06:14:44", "2026-11-02 17:34:19"),
        ],
    )
    ok &= check("本人时段内的 iwan_flow 命中", utils.alert_in_window("2026-11-02 10:02:00", "222.195.81.49", 40001, "8.8.8.8", 53, idx))
    ok &= check("他人时段（15:00）的同内网 IP 映射被 own_windows 过滤", not utils.alert_in_window("2026-11-02 15:02:00", "222.195.81.49", 40002, "8.8.8.8", 53, idx))
    ok &= check("eduroam nat_logs 滞后 38 秒的同五元组告警命中", utils.alert_in_window("2026-11-02 12:14:44", "210.45.118.14", 59373, "109.244.227.99", 8081, idx))
    ok &= check("同出口其它端口告警不命中", not utils.alert_in_window("2026-11-02 12:14:44", "210.45.118.14", 62726, "47.85.133.231", 8080, idx))
finally:
    utils.ch_soft = saved_u_ch

print("3) _identity_by_ip_uncached 过滤占位符 N/A，保留硬件 MAC/AP 线索")
saved_maria, saved_uch2 = utils.maria_soft, utils.ch_soft


def fake_maria(fn, default=None, timeout=None):
    class FakeCur:
        def __init__(self):
            self._res = []

        def execute(self, sql, params=None):
            if "FROM host_histories" in sql:
                self._res = [("N/A", "4294cea2bba9", "AC-1", "AP-Room101", "Online")]
            elif "FROM wlt_maps" in sql:
                self._res = [("N/A", "4294cea2bba9")]
            elif "FROM lan_statuses" in sql:
                self._res = []

        def fetchall(self):
            return self._res

        def fetchone(self):
            return self._res[0] if self._res else None

    return fn(FakeCur())


utils.maria_soft = fake_maria
utils.ch_soft = lambda *a, **k: [["N/A", "4294cea2bba9", "2026-11-02 15:57:40"]]
try:
    utils._MEMO.clear()
    ident_na = utils.identity_by_ip("114.214.192.234", "2026-11-02 09:57:40", "2026-11-02 21:57:40", at="2026-11-02 15:57:40")
    ok &= check("占位符 N/A 不再作为 username 返回", ident_na is not None and ident_na.get("username") is None, str(ident_na))
    ok &= check("MAC 与无线 AP 线索仍完整保留", ident_na.get("mac") == "4294cea2bba9" and "AP-Room101" in str(ident_na.get("location")))
finally:
    utils.maria_soft, utils.ch_soft = saved_maria, saved_uch2
    utils._MEMO.clear()

print("4) CGNAT 出向报告原始告警明细防串号 & 轮转直连公网地址按本人时段过滤")
with tempfile.TemporaryDirectory() as tmp:
    s1, s2, s3, s4, s5, s6 = (
        utils.user_ip_lifecycles, utils.resolve_nat_pairs, utils.nat_intervals,
        utils.devices_for_ips, utils.nat_sharing, ao.ch_soft
    )
    utils.user_ip_lifecycles = lambda u, t0, t1: [
        {"ip": "100.65.29.125", "start": "2026-11-02 06:14:44", "end": "2026-11-02 17:34:19", "kinds": ["无线"], "cgnat": True},
        {"ip": "210.45.114.209", "start": "2026-11-02 12:00:00", "end": "2026-11-02 14:00:00", "kinds": ["在线"], "cgnat": False},
    ]
    utils.resolve_nat_pairs = lambda ip, t0, t1, limit=8000: [
        {"nat_ip": "210.45.118.14", "nat_port": 59373, "first": "2026-11-02 12:14:06", "last": "2026-11-02 12:14:06", "flows": 5}
    ]
    utils.nat_intervals = lambda ips, t0, t1, windows=None: {
        ("210.45.118.14", 59373): [("2026-11-02 12:14:01", "2026-11-02 12:19:06", "109.244.227.99", 8081)]
    }
    utils.devices_for_ips = lambda *a, **k: {}
    utils.nat_sharing = lambda *a, **k: 1200

    def fake_ao_ch(sql: str, *a, **k):
        if "FROM logs_db.huawei_ips_logs" in sql and "ORDER BY abs(dateDiff" in sql:
            return [["2026-11-02 12:14:44", "210.45.118.14", "59373", "109.244.227.99", "8081", "TCP", "Test_Exploit", "HIGH", "Permit & Logging", "202.38.95.15"]]
        if "FROM logs_db.huawei_ips_logs" in sql:
            return [
                # 本人 CGNAT 告警
                ["2026-11-02 12:14:44", "210.45.118.14", "59373", "109.244.227.99", "8081", "Test_Exploit", "Permit & Logging", "Web", "", "HIGH", "TCP", "202.38.95.15"],
                # 同出口他人端口告警（必须被丢弃，且绝不能进 raw_alerts）
                ["2026-11-02 18:12:25", "210.45.118.14", "62726", "47.85.133.231", "8080", "Stranger_SQLi", "Permit & Logging", "Web", "", "MEDIUM", "TCP", "202.38.95.15"],
                # 轮转直连公网 IP 在本人时段外的告警（10:00 不在 12:00~14:00 内，必须被丢弃）
                ["2026-11-02 10:00:00", "210.45.114.209", "51111", "223.5.5.5", "53", "OtherUser_Tunnel", "Permit & Logging", "DNS", "", "MEDIUM", "UDP", "202.38.95.15"],
                # 轮转直连公网 IP 在本人时段内的告警（13:00 在 12:00~14:00 内，应当保留）
                ["2026-11-02 13:00:00", "210.45.114.209", "52222", "223.5.5.5", "53", "Own_Direct_Alert", "Permit & Logging", "DNS", "", "MEDIUM", "UDP", "202.38.95.15"],
            ]
        return []

    ao.ch_soft = fake_ao_ch
    saved_nl = utils.natlog_flow_summary
    utils.natlog_flow_summary = lambda *a, **k: []
    try:
        out_md = Path(tmp) / "outbound_test_20261102_121444.md"
        ev = ao.analyze_outbound(
            "test_user", "2026-11-02 12:14:44", report_path=str(out_md),
            risk_score=30, known_cgnat_ip="100.65.29.125",
            probe_ip="210.45.118.14", probe_port=59373,
        )
        kept_attacks = {x["attack"] for x in ev["alerts_detail"]}
        raw_attacks = {x["attack"] for x in ev["raw_alerts"]}
        ok &= check("安全告警保留本人 CGNAT 与时段内直连告警", kept_attacks == {"Test_Exploit", "Own_Direct_Alert"}, str(kept_attacks))
        ok &= check("安全告警排除同出口他人与直连跨时段告警", "Stranger_SQLi" not in kept_attacks and "OtherUser_Tunnel" not in kept_attacks)
        ok &= check("原始告警明细零串号（不含 Stranger_SQLi / OtherUser_Tunnel）", raw_attacks == {"Test_Exploit", "Own_Direct_Alert"}, str(raw_attacks))
    finally:
        (utils.user_ip_lifecycles, utils.resolve_nat_pairs, utils.nat_intervals,
         utils.devices_for_ips, utils.nat_sharing, ao.ch_soft) = (s1, s2, s3, s4, s5, s6)
        utils.natlog_flow_summary = saved_nl

print("5) check_marking 支持 claim_spans，且 _collapse_batch 退回 pending 时清掉旧 analysis_kind")
claims_test = [{
    "kind": "spans",
    "src": "202.38.87.117",
    "spans": [("2026-11-02 13:12:40", "2026-11-02 15:26:21")],
}]
ok &= check("claim_spans 时段内判定覆盖", cm.covered(claims_test, "202.38.87.117", "1.2.3.4", 55247, "2026-11-02 14:01:56", "2026-11-02"))
ok &= check("claim_spans 时段外判定未覆盖", not cm.covered(claims_test, "202.38.87.117", "1.2.3.4", 55247, "2026-11-02 18:00:00", "2026-11-02"))

mem_conn = sqlite3.connect(":memory:")
mem_conn.row_factory = sqlite3.Row
mem_conn.executescript(mo.SCHEMA)
mem_conn.execute(
    """INSERT INTO daily_events (fingerprint, alert_date, src_ip, src_port, dst_ip, dst_port,
       direction, last_seen, state, is_processed, analysis_kind)
       VALUES ('fp1','2026-11-02','202.38.70.1',1000,'8.8.8.8',53,'OUTBOUND','2026-11-02 12:00:00','running',0,'related'),
              ('fp2','2026-11-02','202.38.70.1',1001,'8.8.8.8',53,'OUTBOUND','2026-11-02 12:01:00','running',1,'related')"""
)
jobs = [
    {"event": dict(mem_conn.execute("SELECT * FROM daily_events WHERE fingerprint='fp1'").fetchone()), "kind": "outbound"},
    {"event": dict(mem_conn.execute("SELECT * FROM daily_events WHERE fingerprint='fp2'").fetchone()), "kind": "outbound"},
]
leaders, collapsed = mo._collapse_batch(mem_conn, "2026-11-02", jobs)
r2 = mem_conn.execute("SELECT state, is_processed, analysis_kind FROM daily_events WHERE fingerprint='fp2'").fetchone()
ok &= check("_collapse_batch 退回 pending 时清空 analysis_kind 与 is_processed",
            collapsed == 1 and r2["state"] == "pending" and r2["is_processed"] == 0 and r2["analysis_kind"] is None,
            str(dict(r2)))
mem_conn.close()

if not ok:
    sys.exit(1)
print("\n五项核查修复回归自测：全部通过")
