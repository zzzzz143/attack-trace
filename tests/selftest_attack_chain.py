# -*- coding: utf-8 -*-
"""MITRE ATT&CK 映射、CGNAT 感知攻击链关联与高危排序自测（离线，不连外部数据库）。"""
from __future__ import annotations

import os
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
os.chdir(ROOT)
sys.path.insert(0, str(ROOT))

import attack_chain as ac  # noqa: E402
import main_orchestrator as mo  # noqa: E402
import utils  # noqa: E402


def check(label: str, cond: bool, detail: str = "") -> bool:
    print(f"  [{'OK' if cond else '×'}] {label}" + (f" ({detail})" if detail and not cond else ""))
    return cond


ok = True

print("1) ATT&CK 战术映射与新增高危家族分类")
s_rat = ac.map_attck("SilverFox_RAT_Dushu_Connection", "OUTBOUND", 8080)
s_mine = ac.map_attck("Stratum_Mining_Protocol_xmrig_submit_Message", "OUTBOUND", 3333)
s_rce = ac.map_attck("CVE-2021-44228_Apache_Log4j2_Remote_Code_Execution_Vulnerability", "INBOUND", 80)
s_lat = ac.map_attck("Generic_Password_Blasting_Attempt(SSH)", "INTERNAL", 22)
ok &= check("银狐木马映射 TA0011 远控", s_rat.tactic_id == "TA0011" and s_rat.subkind == "rat_c2")
ok &= check("矿池提交保留矿工线索，不凭网络告警断定资源劫持", not s_mine.tactic_id and s_mine.subkind == "miner")
ok &= check("公网 Web RCE 告警映射为初始访问尝试", (s_rce.tactic_id, s_rce.technique_id) == ("TA0001", "T1190"))
ok &= check("校内 SSH 口令爆破保持凭据访问", (s_lat.tactic_id, s_lat.technique_id) == ("TA0006", "T1110"))
ok &= check("遗漏家族现已归为 intrusion",
            utils.category_of("SilverFox_RAT_Dushu_Connection", "OUTBOUND") == "intrusion"
            and utils.category_of("Stratum_Mining_Protocol_xmrig", "OUTBOUND") == "intrusion"
            and utils.category_of("CVE-2023-6553_WordPress_Remote_Code_Execution", "INBOUND") == "intrusion")

print("1a) 未知、冲突和流量上下文")
for signature, direction, port, proto, expected in [
    ("Automated guesses of account secrets over SSH", "INTERNAL", 22, "TCP", "T1110"),
    ("Observed enumeration of listening services", "INTERNAL", 445, "TCP", "T1046"),
    ("远程执行任意代码告警", "INBOUND", 8080, "TCP", "T1190"),
    ("Remote command execution", "INBOUND", 8080, "UDP", ""),
    ("Remote command execution", "INBOUND", 25, "TCP", ""),
    ("Password guessing and port sweep", "INBOUND", 22, "TCP", ""),
    ("Known Trojan Generic Detection", "OUTBOUND", 443, "TCP", ""),
    ("CVE-2026-12345", "INBOUND", 443, "TCP", ""),
    ("Unclassified vendor anomaly", "INBOUND", 443, "TCP", ""),
    ("Vendor Service Response Denial of Service Vulnerability", "INBOUND", 80, "TCP", ""),
    ("Generic SQL Injection Attack Via Logic Expression (RawHeader)", "OUTBOUND", 8080, "TCP", ""),
    ("Backdoor WebShell Access Attempt", "INBOUND", 80, "TCP", ""),
    ("Stratum mining subscribe message", "OUTBOUND", 3333, "TCP", ""),
    ("TCP SYN flood", "INBOUND", 443, "TCP", "T1498"),
]:
    stage = ac.map_attck(signature, direction, port, protocol=proto)
    ok &= check(signature, stage.technique_id == expected and (bool(expected) or not stage.tactic_id), str(stage))

c2_metadata = {"attack_name": "Controller beacon", "direction": "OUTBOUND",
               "src_port": 50000, "dst_port": 443, "protocol": "TCP"}
c2_only_tactic = ac.map_attck_event(c2_metadata)
ok &= check("端口号不足以猜测远控使用的协议", c2_only_tactic.tactic_id == "TA0011" and not c2_only_tactic.technique_id)
ok &= check("明确为 HTTP 后可映射协议技术", ac.map_attck_event({**c2_metadata, "application": "HTTP"}).technique_id == "T1071")
ok &= check("DNS 代转发和服务器回包不作为远控节点",
            not ac.map_attck_event({**c2_metadata, "dst_port": 53, "application": "DNS"}).tactic_id
            and not ac.map_attck_event({**c2_metadata, "src_port": 80, "dst_port": 50123}).tactic_id)

review = ac.rank_report({
    "kind": "outbound",
    "alerts_detail": [c2_metadata, {**c2_metadata, "application": "HTTP"}, {"attack": "Mining subscribe", "dst_port": 3333}],
    "raw_alerts": [{"attack": "Port scan", "direction": "INBOUND", "dst_port": 80}],
}, include_attck_audit=True)
proof = review["attck_audit"]
ok &= check("报告证据和分布标签复用同一判定，采信已核验明细",
            [t["id"] for t in review["tactics"]] == ["TA0011"] and proof["reviewed_rows"] == 3
            and sum(proof["unmapped_reasons"].values()) == 1
            and proof["by_tactic"]["TA0011"]["rows"] == 2
            and set(proof["by_tactic"]["TA0011"]["techniques"]) == {"T1071"}
            and [r["row"] for r in proof["by_tactic"]["TA0011"]["samples"]] == [1, 2])

flow = {"src_ip": "192.0.2.1", "dst_ip": "192.0.2.2", "time": "2026-11-02 12:05:00", "attack": "Port scan"}
scoped = ac.rank_report({
    "kind": "inbound", "subject": flow["dst_ip"], "attacker": flow["src_ip"],
    "window": ["2026-11-02 12:00:00", "2026-11-02 12:10:00"],
    "raw_alerts": [flow, {**flow, "src_ip": "192.0.2.3", "attack": "Password guessing"},
                   {**flow, "time": "2026-11-02 12:12:00", "attack": "Password guessing"}],
}, include_attck_audit=True)
ok &= check("其他来源或报告窗外的告警不为当前入向报告增加战术",
            [t["id"] for t in scoped["tactics"]] == ["TA0043"]
            and sum(scoped["attck_audit"]["unmapped_reasons"].values()) == 2)
shared = ac.rank_report({"kind": "unresolved", "subject": flow["src_ip"], "is_nat_carrier": True,
                         "alert_time": flow["time"], "raw_alerts": [flow]}, include_attck_audit=True)
ok &= check("共享出口缺少端口范围时不继承出口上的战术", not shared["tactics"])

print("2) CGNAT 共享出口隔离：不同端口的用户绝不能拼成伪攻击链")
cgnat_events = [
    {
        "fingerprint": "cgnat_u1", "alert_date": "2026-11-02",
        "src_ip": "210.45.118.14", "src_port": 50001, "identity_port": 50001,
        "dst_ip": "8.8.8.8", "dst_port": 8080, "direction": "OUTBOUND",
        "attack_name": "Command_Injection_With_Keyword_Echo_Attempt",
        "severity": "MEDIUM", "action": "Permit & Logging", "event_count": 3,
        "first_seen": "2026-11-02 10:00:00", "last_seen": "2026-11-02 10:00:05",
    },
    {
        "fingerprint": "cgnat_u2", "alert_date": "2026-11-02",
        "src_ip": "210.45.118.14", "src_port": 60002, "identity_port": 60002,
        "dst_ip": "1.1.1.1", "dst_port": 9993, "direction": "OUTBOUND",
        "attack_name": "FRP_Proxy_Reverse_Default_TLS_Connection_Heartbeat_Response",
        "severity": "MEDIUM", "action": "Permit & Logging", "event_count": 10,
        "first_seen": "2026-11-02 10:00:10", "last_seen": "2026-11-02 10:00:20",
    },
]
chains_cgnat, map_cgnat = ac.correlate_events(cgnat_events)
ok &= check("同出口不同端口未产生伪跨阶段链", len(chains_cgnat) == 0, str(chains_cgnat))

unknown = {**cgnat_events[1], "fingerprint": "unknown", "attack_name": "Vendor Generic Unexpected Marker"}
callback = {**unknown, "fingerprint": "callback", "attack_name": "Controller beacon"}
unknown_chains, unknown_map = ac.correlate_events([unknown, callback])
ok &= check("未知事件不补齐阶段且不继承攻击链提权",
            not unknown_chains and unknown_map["unknown"]["stage_count"] == 0 and unknown_map["unknown"]["chain_bonus"] == 0)
unmapped_report = ac.rank_report({"kind": "inbound", "raw_alerts": [{"attack": unknown["attack_name"], "dst_port": 443}]})
ok &= check("报告保留未知告警的风险计算但不给出 ATT&CK 标签", not unmapped_report["tactics"])

print("3) 失陷闭环提权 & EXTERNAL 压队尾验证")
raw_batch = [
    # 外部到外部 HIGH 噪音（以往排第一白占配额）
    {
        "fingerprint": "fp_ext_high", "alert_date": "2026-11-02",
        "src_ip": "45.33.1.1", "src_port": 4000, "dst_ip": "8.8.4.4", "dst_port": 80,
        "protocol": "TCP", "application": "Web", "http_host": "",
        "direction": "EXTERNAL", "attack_name": "Netis_Netcore_Router_default_credential_Remote_Code_Execution",
        "severity": "HIGH", "action": "Drop", "event_count": 500, "src_port_count": 1,
        "first_seen": "2026-11-02 09:00:00", "last_seen": "2026-11-02 09:10:00",
    },
    # 单点已拦截 HIGH 扫描
    {
        "fingerprint": "fp_single_high_drop", "alert_date": "2026-11-02",
        "src_ip": "91.200.1.2", "src_port": 51234, "dst_ip": "202.38.64.46", "dst_port": 80,
        "protocol": "TCP", "application": "Web", "http_host": "",
        "direction": "INBOUND", "attack_name": "Suspicious_Apache_File_Access",
        "severity": "HIGH", "action": "Drop & Logging", "event_count": 2, "src_port_count": 1,
        "first_seen": "2026-11-02 11:00:00", "last_seen": "2026-11-02 11:00:05",
    },
    # 真实失陷主机（单机资产 202.38.68.72）：先遭入向 MEDIUM RCE，随后发起出向 MEDIUM 反连木马
    {
        "fingerprint": "fp_comp_in", "alert_date": "2026-11-02",
        "src_ip": "103.10.20.30", "src_port": 33221, "dst_ip": "202.38.68.72", "dst_port": 8080,
        "protocol": "TCP", "application": "Web", "http_host": "",
        "direction": "INBOUND", "attack_name": "ThinkPHP_5_Remote_Code_Execution_Vulnerability",
        "severity": "MEDIUM", "action": "Permit & Logging", "event_count": 3, "src_port_count": 1,
        "first_seen": "2026-11-02 12:00:00", "last_seen": "2026-11-02 12:01:00",
    },
    {
        "fingerprint": "fp_comp_out", "alert_date": "2026-11-02",
        "src_ip": "202.38.68.72", "src_port": 49123, "dst_ip": "103.10.20.30", "dst_port": 4444,
        "protocol": "TCP", "application": "Unknown", "http_host": "",
        "direction": "OUTBOUND", "attack_name": "SilverFox_RAT_Dushu_Connection",
        "severity": "MEDIUM", "action": "Permit & Logging", "event_count": 12, "src_port_count": 1,
        "first_seen": "2026-11-02 12:02:00", "last_seen": "2026-11-02 12:15:00",
    },
]
scored = mo.score_events(raw_batch, {"src": set(), "dst": set(), "triple": set(), "triple_count": {}})
conn = sqlite3.connect(":memory:")
conn.row_factory = sqlite3.Row
conn.executescript(mo.SCHEMA)
mo.store_events(conn, scored)
claimed = [r["fingerprint"] for r in mo.claim(conn, "2026-11-02", 10, "w1")]
conn.close()

ok &= check("失陷闭环的两条 MEDIUM 事件提权排在已拦截单点 HIGH 扫描之前",
            set(claimed[:2]) == {"fp_comp_in", "fp_comp_out"}, str(claimed))
ok &= check("EXTERNAL 外部噪音被压到队尾", claimed[-1] == "fp_ext_high", str(claimed))
_, missing_action_in, known_action_out = raw_batch[1:]
no_action_chains, _ = ac.correlate_events([{**missing_action_in, "action": ""}, known_action_out])
ok &= check("缺失处置动作的入向告警不作为闭环证据", not no_action_chains)

if not ok:
    sys.exit(1)
print("\n攻击链关联与高危优先排序自测：全部通过")
