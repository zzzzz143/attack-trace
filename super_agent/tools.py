# -*- coding: utf-8 -*-
"""Grounded Read-Only Provenance Toolset (`ToolRegistry`) for System-2 Workers.

Every tool:
  1. Executes deterministic, SQL-guarded read-only queries or local index lookups;
  2. Returns both human/LLM-readable structured `data` AND explicit `proved_*` sets
     (`proved_ips`, `proved_accounts`, `proved_macs`, `proved_ports`) recorded into
     `sa_tool_receipts` so the Out-of-Loop Watchdog can enforce zero hallucination!
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any, Callable

import attack_chain
import config
import utils
from super_agent.environment import EnvDiscoveryAgent


@dataclass
class ToolExecutionResult:
    tool_name: str
    ok: bool
    summary: str
    data: dict[str, Any] = field(default_factory=dict)
    proved_ips: list[str] = field(default_factory=list)
    proved_accounts: list[str] = field(default_factory=list)
    proved_macs: list[str] = field(default_factory=list)
    proved_ports: list[str] = field(default_factory=list)
    elapsed_ms: float = 0.0


def _norm_mac(mac: str) -> str:
    clean = re.sub(r"[^0-9a-fA-F]", "", str(mac or "")).lower()
    return clean if len(clean) == 12 else str(mac or "").strip().lower()


def _valid_account(u: Any) -> str:
    s = str(u or "").strip()
    if not s or s.upper() in ("N/A", "N\\A", "NONE", "NULL", "-", "UNKNOWN"):
        return ""
    low = s.lower()
    if low.startswith(("huawei-bras-", "anonymous@")) or "@nat" in low:
        return ""
    hex_only = re.sub(r"[:.-]", "", low)
    if len(hex_only) == 12 and re.fullmatch(r"[0-9a-f]{12}", hex_only):
        return ""
    return s


# --------------------------------------------------------------------------
# Tool 1: Classify IP Role (8-Class Ledger + EnvironmentProfile)
# --------------------------------------------------------------------------
def tool_classify_ip_role(ip: str, alert_time: str = "") -> ToolExecutionResult:
    t0 = time.time()
    try:
        clean_ip = utils.check_ip(ip)
    except Exception as exc:  # noqa: BLE001
        return ToolExecutionResult("classify_ip_role", False, f"非法 IP 参数: {exc}")

    verdict = utils.ip_verdict(clean_ip)
    prior = utils.ip_prior(clean_ip)
    shared = utils.is_shared_nat(clean_ip, alert_time or None)
    scope = utils.describe_scope(clean_ip)
    data = {
        "ip": clean_ip,
        "scope": scope,
        "is_shared_nat": bool(shared),
        "verdict_kind": verdict.get("kind") or "",
        "verdict_source": verdict.get("source") or "",
        "evidence": verdict.get("evidence") or verdict.get("reason") or "",
        "class_no": prior.get("class_no", 0),
        "class_name": prior.get("class_name") or "",
        "prior_net24": prior.get("prior_name") if prior.get("enough") else "",
    }
    summary = (
        f"IP `{clean_ip}` 定性：`{data['verdict_kind'] or scope}`"
        f"（共享NAT={data['is_shared_nat']}，来源={data['verdict_source']}，"
        f"判据={data['evidence'][:80] or '网段规则'}）"
    )
    return ToolExecutionResult(
        tool_name="classify_ip_role",
        ok=True,
        summary=summary,
        data=data,
        proved_ips=[clean_ip],
        elapsed_ms=(time.time() - t0) * 1000,
    )


# --------------------------------------------------------------------------
# Tool 2: 5-Tuple NAT & AAA Progressive Session Trace
# --------------------------------------------------------------------------
def tool_trace_nat_session(
    ip: str,
    port: int | str | None = None,
    alert_time: str = "",
    dst_ip: str = "",
    dst_port: int | str | None = None,
) -> ToolExecutionResult:
    t0 = time.time()
    try:
        clean_ip = utils.check_ip(ip)
    except Exception as exc:  # noqa: BLE001
        return ToolExecutionResult("trace_nat_session", False, f"非法 IP: {exc}")

    base = utils.parse_ts(alert_time) if alert_time else utils.parse_ts(time.strftime("%Y-%m-%d %H:%M:%S"))
    w_lo = base - timedelta(hours=config.WINDOW_HOURS)
    w_hi = base + timedelta(hours=config.WINDOW_HOURS)
    p_val = int(port) if (port not in (None, "", "0", 0) and str(port).isdigit()) else None

    res = utils.resolve_identity(
        clean_ip,
        p_val,
        w_lo,
        w_hi,
        at=base,
        dest_ip=dst_ip if dst_ip else None,
    )
    ident = res.get("identity") or {}
    acct = _valid_account(ident.get("username"))
    mac = _norm_mac(ident.get("mac") or "")
    cgnat_ip = str(res.get("cgnat_ip") or "")
    amb = res.get("ambiguous_candidates") or []

    proved_ips = [clean_ip]
    if cgnat_ip:
        proved_ips.append(cgnat_ip)
    proved_accts = [acct] if acct else []
    proved_macs = [mac] if mac else []
    for cand in amb[:5]:
        if cand.get("cgnat_ip"):
            proved_ips.append(str(cand["cgnat_ip"]))

    data = {
        "query_ip": clean_ip,
        "query_port": p_val,
        "alert_time": utils.fmt(base),
        "outcome": res.get("outcome") or ("resolved" if acct else "unresolved"),
        "direct": bool(res.get("direct")),
        "cgnat_ip": cgnat_ip,
        "username": acct,
        "mac": mac,
        "location": ident.get("location") or "",
        "nat_offset_sec": res.get("nat_offset_sec"),
        "ambiguous_candidates": amb[:5],
        "chain": res.get("chain") or [],
    }
    if acct:
        summary = f"五元组归因命中：`{clean_ip}:{p_val or '*'}` → 内网 `{cgnat_ip or clean_ip}` → 账号 `{acct}`（位置：{data['location'] or '未知'}）"
    elif amb:
        summary = f"五元组存在 {len(amb)} 个并发近似候选（Fail-Closed 拒绝猜测）：{[c.get('cgnat_ip') for c in amb[:3]]}"
    else:
        summary = f"五元组常规链路未命中有效个人账号（outcome={data['outcome']}，内网候选={cgnat_ip or '无'}）"

    return ToolExecutionResult(
        tool_name="trace_nat_session",
        ok=True,
        summary=summary,
        data=data,
        proved_ips=proved_ips,
        proved_accounts=proved_accts,
        proved_macs=proved_macs,
        proved_ports=[str(p_val)] if p_val else [],
        elapsed_ms=(time.time() - t0) * 1000,
    )


# --------------------------------------------------------------------------
# Tool 3: BRAS Session EAV Deep Probe (`netdev.bras_user_info`)
# --------------------------------------------------------------------------
def tool_probe_bras_session(ip: str, alert_time: str = "") -> ToolExecutionResult:
    """Cracks dynamic BRAS dial-up IPs & CGNAT inner IPs via netdev.bras_user_info EAV snapshots."""
    t0 = time.time()
    try:
        clean_ip = utils.check_ip(ip)
    except Exception as exc:  # noqa: BLE001
        return ToolExecutionResult("probe_bras_session", False, f"非法 IP: {exc}")

    base = utils.parse_ts(alert_time) if alert_time else utils.parse_ts(time.strftime("%Y-%m-%d %H:%M:%S"))
    lo = utils.fmt(base - timedelta(minutes=35))
    hi = utils.fmt(base + timedelta(minutes=35))

    rows = utils.ch2_soft(
        f"""
        SELECT toString(device_ip) AS bras_ip,
               any(device_name) AS bras_name,
               key AS session_id,
               anyIf(value, path='username') AS username,
               anyIf(value, path='mac_address') AS mac,
               anyIf(value, path='interface') AS interface,
               anyIf(value, path='vlan') AS vlan,
               anyIf(value, path='ipv6_address') AS ipv6,
               toString(min(collection_time)) AS first_seen,
               toString(max(collection_time)) AS last_seen
        FROM netdev.bras_user_info
        WHERE collection_time BETWEEN '{lo}' AND '{hi}'
          AND (device_ip, key) IN (
              SELECT device_ip, key
              FROM netdev.bras_user_info
              WHERE collection_time BETWEEN '{lo}' AND '{hi}'
                AND path = 'ip_address'
                AND value = '{clean_ip}'
          )
        GROUP BY device_ip, key
        LIMIT 10
        FORMAT TSV
        """
    )

    sessions = []
    proved_accts: list[str] = []
    proved_macs: list[str] = []
    proved_ports: list[str] = []

    for r in rows or []:
        if len(r) < 10:
            continue
        u = _valid_account(r[3])
        m = _norm_mac(r[4])
        # Also cross-check MAC in radiusview if BRAS username is a generic @nateduroam realm string
        mac_owners = []
        if m and ("@nat" in u.lower() or not u):
            owners = utils.identity_by_mac(m) or []
            for o in owners[:3]:
                ou = _valid_account(o.get("username"))
                if ou:
                    mac_owners.append(ou)
                    proved_accts.append(ou)
        if u:
            proved_accts.append(u)
        if m:
            proved_macs.append(m)
        if r[5]:
            proved_ports.append(f"{r[1]}:{r[5]}")
        sessions.append({
            "bras_ip": r[0],
            "bras_name": r[1],
            "session_id": r[2],
            "bras_username": u,
            "mac": m,
            "mac_radius_owners": mac_owners,
            "interface": r[5],
            "vlan": r[6],
            "ipv6": r[7],
            "window": f"{r[8][:19]} ~ {r[9][:19]}",
        })

    if sessions:
        s0 = sessions[0]
        summary = (
            f"BRAS 会话表命中 `{clean_ip}`：设备 `{s0['bras_name']}` 接口 `{s0['interface']}` "
            f"MAC `{s0['mac'] or '未知'}` 账号 `{s0['bras_username'] or '无'}`"
            + (f"（MAC 历史实名：{s0['mac_radius_owners']}）" if s0["mac_radius_owners"] else "")
        )
    else:
        summary = f"BRAS 会话快照（`{lo}` ~ `{hi}`）未查到 `{clean_ip}` 的拨号记录（可能已过保留期或非 BRAS 纳管段）。"

    return ToolExecutionResult(
        tool_name="probe_bras_session",
        ok=True,
        summary=summary,
        data={"ip": clean_ip, "window": [lo, hi], "sessions": sessions},
        proved_ips=[clean_ip],
        proved_accounts=proved_accts,
        proved_macs=proved_macs,
        proved_ports=proved_ports,
        elapsed_ms=(time.time() - t0) * 1000,
    )


# --------------------------------------------------------------------------
# Tool 4: L2 Switch ARP / MAC Hop-by-Hop Port Descent
# --------------------------------------------------------------------------
def tool_trace_l2_switch_port(ip: str, alert_time: str = "") -> ToolExecutionResult:
    t0 = time.time()
    try:
        clean_ip = utils.check_ip(ip)
    except Exception as exc:  # noqa: BLE001
        return ToolExecutionResult("trace_l2_switch_port", False, f"非法 IP: {exc}")

    if utils.is_shared_nat(clean_ip, alert_time or None):
        return ToolExecutionResult(
            tool_name="trace_l2_switch_port",
            ok=True,
            summary=f"安全拦截：`{clean_ip}` 是共享 CGNAT 出口网关，追查其二层端口只会落到核心网关路由器，已拒绝。",
            data={"ip": clean_ip, "skipped_shared_nat": True},
            proved_ips=[clean_ip],
            elapsed_ms=(time.time() - t0) * 1000,
        )

    base = utils.parse_ts(alert_time) if alert_time else utils.parse_ts(time.strftime("%Y-%m-%d %H:%M:%S"))
    lo = utils.fmt(base - timedelta(hours=config.DEVICE_WINDOW_HOURS))
    hi = utils.fmt(base + timedelta(hours=config.DEVICE_WINDOW_HOURS))

    dev = utils.device_trace(clean_ip, lo, hi) or {}
    mac = _norm_mac(dev.get("mac") or "")
    proved_ips: list[str] = [clean_ip]
    proved_macs = [mac] if mac else []
    proved_accts: list[str] = []
    proved_ports: list[str] = []

    if dev.get("access"):
        acc = dev["access"]
        proved_ports.append(f"{acc.get('device')}:{acc.get('port')}")
    for h in dev.get("descend") or []:
        if h.get("device") and h.get("port"):
            proved_ports.append(f"{h['device']}:{h['port']}")
        if h.get("device") and h.get("member_port"):
            proved_ports.append(f"{h['device']}:{h['member_port']}")
    wl = dev.get("wireless") or {}
    if wl.get("ap_name"):
        proved_ports.append(f"{wl.get('ac') or 'AC'}:{wl['ap_name']}")
    rt = dev.get("route") or {}
    if rt.get("router"):
        if rt.get("interface"):
            proved_ports.append(f"{rt['router']}:{rt['interface']}")
        if rt.get("next_hop_port"):
            proved_ports.append(f"{rt['router']}:{rt['next_hop_port']}")
        nh = str(rt.get("next_hop") or "").strip()
        if nh and nh != "0.0.0.0":
            proved_ips.append(nh)
        nh_m = _norm_mac(rt.get("next_hop_mac") or "")
        if nh_m:
            proved_macs.append(nh_m)

    owners = []
    if mac:
        for o in (utils.identity_by_mac(mac) or [])[:5]:
            ou = _valid_account(o.get("username"))
            if ou:
                owners.append(o)
                proved_accts.append(ou)

    v_disp = utils.format_vlan(dev.get("vlan"), dev.get("vlan_name") or "")
    if mac:
        vm_tag = f"（{dev['vm_vendor']}）" if dev.get("vm_vendor") else ""
        summary = (
            f"二层交换机追溯命中 `{clean_ip}` → MAC `{mac}`{vm_tag}，"
            f"VLAN `{v_disp or '未知'}`，位置：{dev.get('location') or '未定'} "
            f"（可信度：{dev.get('confidence') or '未知'}，逐跳步数：{len(dev.get('descend') or [])}）"
        )
    elif dev.get("verdict") == "routed" and rt:
        summary = (
            f"交换机 ARP 无 `{clean_ip}` 记录，核心路由表命中 `{rt.get('matched_cidr')}`："
            f"`{dev.get('location')}`（可信度：{dev.get('confidence')}）"
        )
    else:
        summary = f"二层交换机追溯未命中 `{clean_ip}`：{dev.get('error') or '无 ARP 与路由记录'}"

    return ToolExecutionResult(
        tool_name="trace_l2_switch_port",
        ok=True,
        summary=summary,
        data={
            "ip": clean_ip,
            "mac": mac,
            "vm_vendor": dev.get("vm_vendor") or "",
            "arp_on": dev.get("arp_on") or "",
            "vlan": dev.get("vlan") or "",
            "vlan_name": dev.get("vlan_name") or "",
            "verdict": dev.get("verdict") or "",
            "port_kind": dev.get("port_kind") or "",
            "location": dev.get("location") or "",
            "confidence": dev.get("confidence") or "",
            "descend_hops": dev.get("descend") or [],
            "wireless": wl or None,
            "route_fallback": rt or None,
            "ipv6": dev.get("ipv6") or [],
            "mac_history_owners": owners,
            "error": dev.get("error") or "",
        },
        proved_ips=proved_ips,
        proved_accounts=proved_accts,
        proved_macs=proved_macs,
        proved_ports=proved_ports,
        elapsed_ms=(time.time() - t0) * 1000,
    )


# --------------------------------------------------------------------------
# Tool 5: DPI DNS & Domain Footprint Probe (`panalog_db.dnsquery_new` + `iwan_flow`)
# --------------------------------------------------------------------------
def tool_probe_dns_footprint(ip_or_domain: str, alert_time: str = "") -> ToolExecutionResult:
    t0 = time.time()
    target = str(ip_or_domain or "").strip()
    if not target:
        return ToolExecutionResult("probe_dns_footprint", False, "查询目标为空")

    base = utils.parse_ts(alert_time) if alert_time else utils.parse_ts(time.strftime("%Y-%m-%d %H:%M:%S"))
    lo = utils.fmt(base - timedelta(minutes=30))
    hi = utils.fmt(base + timedelta(minutes=30))

    proved_ips: list[str] = []
    proved_accts: list[str] = []
    proved_macs: list[str] = []
    records: list[dict[str, Any]] = []

    is_ip = utils.parse_addr(target) is not None
    if is_ip:
        clean_ip = utils.check_ip(target)
        proved_ips.append(clean_ip)
        # Check iwan_flow sparse domain column first (fast indexed by src_ip, start_time)
        iw_rows = utils.ch_soft(
            f"""SELECT domain, count() AS c, any(account) AS acct
                FROM logs_db.iwan_flow
                WHERE src_ip = toIPv4('{clean_ip}')
                  AND start_time BETWEEN '{lo}' AND '{hi}'
                  AND domain != ''
                GROUP BY domain ORDER BY c DESC LIMIT 15 FORMAT TSV"""
        )
        for r in iw_rows or []:
            if len(r) >= 3:
                acct = _valid_account(r[2])
                if acct:
                    proved_accts.append(acct)
                records.append({"source": "iwan_flow", "domain": r[0], "hits": int(r[1]), "account": acct, "mac": ""})

        # Also check panalog_db.dnsquery_new in narrow ±10 min partition slice
        lo_narrow = utils.fmt(base - timedelta(minutes=10))
        hi_narrow = utils.fmt(base + timedelta(minutes=10))
        p_rows = utils.ch_soft(
            f"""SELECT domain, count() AS c, any(user_account) AS acct, any(mac_address) AS mac
                FROM panalog_db.dnsquery_new
                WHERE collect_time BETWEEN '{lo_narrow}' AND '{hi_narrow}'
                  AND source_address = toIPv4('{clean_ip}')
                GROUP BY domain ORDER BY c DESC LIMIT 15 FORMAT TSV"""
        )
        for r in p_rows or []:
            if len(r) >= 4:
                acct = _valid_account(r[2])
                mac = _norm_mac(r[3])
                if acct:
                    proved_accts.append(acct)
                if mac:
                    proved_macs.append(mac)
                records.append({"source": "panalog_dns", "domain": r[0], "hits": int(r[1]), "account": acct, "mac": mac})
    else:
        safe_dom = re.sub(r"[^a-zA-Z0-9._-]", "", target)
        p_rows = utils.ch_soft(
            f"""SELECT toString(source_address) AS sip, count() AS c,
                       any(user_account) AS acct, any(mac_address) AS mac
                FROM panalog_db.dnsquery_new
                WHERE domain = '{safe_dom}'
                  AND collect_time BETWEEN '{lo}' AND '{hi}'
                GROUP BY sip ORDER BY c DESC LIMIT 15 FORMAT TSV"""
        )
        for r in p_rows or []:
            if len(r) >= 4:
                sip = r[0]
                acct = _valid_account(r[2])
                mac = _norm_mac(r[3])
                proved_ips.append(sip)
                if acct:
                    proved_accts.append(acct)
                if mac:
                    proved_macs.append(mac)
                records.append({"source": "panalog_dns", "src_ip": sip, "domain": safe_dom, "hits": int(r[1]), "account": acct, "mac": mac})

    summary = (
        f"DNS 遥测命中 {len(records)} 条记录（关联账号={sorted(set(proved_accts))[:3]}，MAC={sorted(set(proved_macs))[:3]}）"
        if records
        else f"窗口 `{lo}` ~ `{hi}` 内未检出 `{target}` 的特殊 DNS 记录。"
    )
    return ToolExecutionResult(
        tool_name="probe_dns_footprint",
        ok=True,
        summary=summary,
        data={"target": target, "records": records},
        proved_ips=proved_ips,
        proved_accounts=proved_accts,
        proved_macs=proved_macs,
        elapsed_ms=(time.time() - t0) * 1000,
    )


# --------------------------------------------------------------------------
# Tool 6: Entity-Scoped MITRE ATT&CK Kill-Chain Correlator
# --------------------------------------------------------------------------
def tool_correlate_kill_chain(target: str) -> ToolExecutionResult:
    t0 = time.time()
    q = str(target or "").strip()
    if not q:
        return ToolExecutionResult("correlate_entity_kill_chain", False, "目标为空")

    is_ip_q = utils.parse_addr(q) is not None
    chains, _ = attack_chain.correlate_from_db(config.STATE_DB, report_dir=config.REPORT_DIR)
    matched = []
    for c in chains:
        t_ent = str(c.get("target_entity") or c["entity"])
        if is_ip_q:
            if q == t_ent or any(q in (e.get("src_ip"), e.get("dst_ip")) for e in (c.get("timeline") or [])):
                matched.append(c)
        else:
            if q.lower() == t_ent.lower() or q.lower() in str(c["entity"]).lower():
                matched.append(c)
        if len(matched) >= 5:
            break

    proved_ips: list[str] = []
    proved_accts: list[str] = []
    for c in matched:
        t_ent = str(c.get("target_entity") or c["entity"])
        if c["entity_type"] == "account" and _valid_account(t_ent):
            proved_accts.append(t_ent)
        elif utils.parse_addr(t_ent) is not None:
            proved_ips.append(t_ent)
        for e in (c.get("timeline") or [])[:10]:
            for ip_k in ("src_ip", "dst_ip"):
                if e.get(ip_k) and utils.parse_addr(e[ip_k]) is not None:
                    proved_ips.append(e[ip_k])

    if matched:
        top = matched[0]
        tactics_str = " → ".join(f"{x['tactic_id']}({x['tactic_cn']})" for x in top["tactics"])
        summary = (
            f"命中 {len(matched)} 条跨阶段攻击链！最高危：`{top['entity_type']}:{top['entity']}` "
            f"[{top['archetype_label']}]（{top['chain_score']} 分，阶段：{tactics_str}，聚合 {top['event_count']} 节点）"
        )
    else:
        summary = f"状态库中未发现 `{q}` 形成跨阶段多步攻击链（属单阶段孤立事件）。"

    return ToolExecutionResult(
        tool_name="correlate_entity_kill_chain",
        ok=True,
        summary=summary,
        data={"target": q, "chains": matched},
        proved_ips=proved_ips,
        proved_accounts=proved_accts,
        elapsed_ms=(time.time() - t0) * 1000,
    )


# --------------------------------------------------------------------------
# Tool 7: Search Verified Historical Reports & Evidence Sidecars
# --------------------------------------------------------------------------
def tool_search_historical_reports(query: str) -> ToolExecutionResult:
    t0 = time.time()
    q = str(query or "").strip().lower()
    if not q:
        return ToolExecutionResult("search_historical_reports", False, "检索词为空")

    rep_dir = Path(config.REPORT_DIR)
    hits: list[dict[str, Any]] = []
    proved_ips: list[str] = []
    proved_accts: list[str] = []
    proved_macs: list[str] = []

    is_ip_query = utils.parse_addr(q) is not None
    is_shared_query = bool(is_ip_query and utils.is_shared_nat(q))
    ip_pat = re.compile(r"(?<![0-9.])" + re.escape(q) + r"(?![0-9])") if is_ip_query else None

    if rep_dir.is_dir():
        for side in sorted(rep_dir.rglob("*.md.json")):
            if any(p.startswith("_") or p.startswith(".") for p in side.parts):
                continue
            try:
                raw_txt = side.read_text(encoding="utf-8-sig")
                if ip_pat is not None:
                    if not ip_pat.search(raw_txt) and not ip_pat.search(side.name):
                        continue
                elif q not in raw_txt.lower() and q not in side.name.lower():
                    continue
                ev = json.loads(raw_txt)
            except (OSError, ValueError):
                continue

            kind = str(ev.get("kind") or side.parent.name)
            subj = str(ev.get("subject") or "")
            v_ident = ev.get("victim_identity") or {}
            v_user = _valid_account(v_ident.get("username"))
            mac = _norm_mac(v_ident.get("mac") or ev.get("device_mac") or "")
            loc = str(v_ident.get("location") or ev.get("device_location") or "")

            # 严防共享 CGNAT 出口跨租户历史串户：按共享出口 IP 泛查旧报告时，旧报告的账号/MAC 仅作历史背景展示，绝不写入当前工单的 proved 回执账本！
            if not is_shared_query:
                if kind == "outbound" and _valid_account(subj):
                    proved_accts.append(_valid_account(subj))
                elif utils.parse_addr(subj) is not None:
                    proved_ips.append(subj)
                if v_user:
                    proved_accts.append(v_user)
                if mac:
                    proved_macs.append(mac)
            elif utils.parse_addr(q) is not None:
                proved_ips.append(q)
            for dip in (ev.get("direct_ips") or []) + (ev.get("cgnat_ips") or []) + (ev.get("public_ips") or []):
                if utils.parse_addr(dip) is not None:
                    proved_ips.append(str(dip))

            rel_id = side.resolve().relative_to(rep_dir.resolve()).as_posix()[:-5]
            hits.append({
                "report_id": rel_id,
                "kind": kind,
                "subject": subj,
                "attacker": ev.get("attacker") or "",
                "victim_user": v_user,
                "mac": mac,
                "location": loc,
                "confidence": ev.get("confidence") or "none",
                "alert_time": ev.get("alert_time") or "",
                "risk_tags": (ev.get("risk_tags") or [])[:4],
                "reason": ev.get("reason") or "",
            })
            if len(hits) >= 8:
                break

    summary = (
        f"历史证据库命中 {len(hits)} 份报告："
        + "；".join(f"`{h['report_id']}` ({h['kind']}: {h['subject']})" for h in hits[:4])
        if hits
        else f"历史报告库中未检索到 `{query}` 相关记录。"
    )
    return ToolExecutionResult(
        tool_name="search_historical_reports",
        ok=True,
        summary=summary,
        data={"query": query, "hits": hits},
        proved_ips=proved_ips,
        proved_accounts=proved_accts,
        proved_macs=proved_macs,
        elapsed_ms=(time.time() - t0) * 1000,
    )


def tool_probe_wireless_ac_client(ip_or_mac: str, alert_time: str = "") -> ToolExecutionResult:
    """Queries netdev.ac_client_info EAV snapshots for live wireless AP floor/room, SSID, hostname, and RSSI."""
    t0 = time.time()
    target = str(ip_or_mac or "").strip()
    if not target:
        return ToolExecutionResult("probe_wireless_ac_client", False, "目标为空")

    base = utils.parse_ts(alert_time) if alert_time else utils.parse_ts(time.strftime("%Y-%m-%d %H:%M:%S"))
    lo = utils.fmt(base - timedelta(minutes=30))
    hi = utils.fmt(base + timedelta(minutes=30))

    is_ip = utils.parse_addr(target) is not None
    if is_ip:
        clean_ip = utils.check_ip(target)
        sub_cond = f"path = 'ip_address' AND value = '{clean_ip}'"
    else:
        mac12 = _norm_mac(target)
        if not re.fullmatch(r"[0-9a-f]{12}", mac12):
            return ToolExecutionResult("probe_wireless_ac_client", False, f"非法 IP 或 MAC 参数: `{target}`")
        dashed = f"{mac12[:4]}-{mac12[4:8]}-{mac12[8:12]}"
        colon = ":".join(mac12[i:i + 2] for i in range(0, 12, 2))
        sub_cond = f"key IN ('{dashed}', '{mac12}', '{colon}')"

    rows = utils.ch2_soft(
        f"""
        SELECT key AS client_mac,
               any(device_name) AS ac_name,
               anyIf(value, path='ip_address') AS ip_val,
               anyIf(value, path='user_name') AS u_val,
               anyIf(value, path='ap_name') AS ap_name,
               anyIf(value, path='ssid') AS ssid,
               anyIf(value, path='hostname') AS hostname,
               anyIf(value, path='rssi') AS rssi,
               anyIf(value, path='vlan_id') AS vlan
        FROM netdev.ac_client_info
        WHERE collection_time BETWEEN '{lo}' AND '{hi}'
          AND (device_ip, key) IN (
              SELECT device_ip, key FROM netdev.ac_client_info
              WHERE collection_time BETWEEN '{lo}' AND '{hi}' AND {sub_cond}
          )
        GROUP BY device_ip, key
        LIMIT 8
        FORMAT TSV
        """
    )

    clients = []
    proved_ips: list[str] = []
    proved_accts: list[str] = []
    proved_macs: list[str] = []
    for r in rows or []:
        if len(r) < 9:
            continue
        cmac = _norm_mac(r[0])
        u = _valid_account(r[3])
        if u and _norm_mac(u) == cmac:
            u = ""
        if cmac:
            proved_macs.append(cmac)
        if r[2] and utils.parse_addr(r[2]) is not None:
            proved_ips.append(r[2])
        if u:
            proved_accts.append(u)
        clients.append({
            "mac": cmac,
            "ac": r[1],
            "ip": r[2],
            "username": u,
            "ap_name": r[4],
            "ssid": r[5],
            "hostname": r[6],
            "rssi": r[7],
            "vlan": r[8],
        })

    if clients:
        c0 = clients[0]
        summary = (
            f"无线 AC 快照命中：MAC `{c0['mac']}` · IP `{c0['ip']}` · 接入楼层 AP `{c0['ap_name']}` "
            f"(SSID `{c0['ssid']}`，主机名 `{c0['hostname'] or '未知'}`，信号 `{c0['rssi']} dBm`)"
        )
    else:
        summary = f"无线 AC 快照（`{lo}` ~ `{hi}`）未检出 `{target}` 的在线记录。"

    return ToolExecutionResult(
        tool_name="probe_wireless_ac_client",
        ok=True,
        summary=summary,
        data={"target": target, "clients": clients},
        proved_ips=proved_ips,
        proved_accounts=proved_accts,
        proved_macs=proved_macs,
        elapsed_ms=(time.time() - t0) * 1000,
    )


# --------------------------------------------------------------------------
# Tool 8: Environment & Telemetry Health Probe
# --------------------------------------------------------------------------
def tool_probe_environment_health(refresh_live: bool = False) -> ToolExecutionResult:
    t0 = time.time()
    agent = EnvDiscoveryAgent()
    prof = agent.discover(save=True) if refresh_live else agent.load_or_default()
    hs = prof.get("health_summary") or {}
    stale = hs.get("stale_tables") or []
    empty = hs.get("disabled_empty_tables") or []
    cgnat_cnt = len((prof.get("topology_inference") or {}).get("discovered_cgnat_egresses") or [])
    summary = (
        f"环境画像模式=`{prof.get('mode')}`：识别活跃 CGNAT 出口 {cgnat_cnt} 个，"
        f"停更滞后表 {len(stale)} 张，已屏蔽空表 {len(empty)} 张。"
    )
    return ToolExecutionResult(
        tool_name="probe_environment_health",
        ok=True,
        summary=summary,
        data=prof,
        elapsed_ms=(time.time() - t0) * 1000,
    )


# --------------------------------------------------------------------------
# Registry + OpenAI Tool Schema Definitions
# --------------------------------------------------------------------------
OPENAI_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "classify_ip_role",
            "description": "根据已生成的环境画像判定一个 IP 的网络拓扑角色（多租户共享 NAT 出口、动态接入地址池、单机静态资产或外部地址）。追查任何具体攻击 IP 前应先调用。",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip": {"type": "string", "description": "待判定的 IPv4 地址"},
                    "alert_time": {"type": "string", "description": "可选告警时间 YYYY-MM-DD HH:MM:SS"},
                },
                "required": ["ip"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "trace_nat_session",
            "description": "针对共享 NAT 出口或内网终端，依据告警五元组与时间窗联合反查地址转换记录及身份认证会话。",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip": {"type": "string"},
                    "port": {"type": "integer", "description": "源端口或转换后端口"},
                    "alert_time": {"type": "string"},
                    "dst_ip": {"type": "string"},
                },
                "required": ["ip"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "probe_bras_session",
            "description": "当常规认证流水未命中或发生采集滞后时，查询宽带接入网关（BRAS/PPPoE/IPoE）在线会话快照反查实名账号、MAC 与逻辑接口。",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip": {"type": "string", "description": "终端获配的地址"},
                    "alert_time": {"type": "string"},
                },
                "required": ["ip"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "trace_l2_switch_port",
            "description": "针对非共享单主机资产（服务器或固定有线终端），沿 L3 ARP → L2 MAC → 交换机级联关系逐跳定位接入交换机物理端口。",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip": {"type": "string"},
                    "alert_time": {"type": "string"},
                },
                "required": ["ip"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "probe_dns_footprint",
            "description": "查询网络域名解析遥测（DNS/DPI 记录），核查可疑远控 C2 域名、恶意载荷域名及关联终端线索。",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip_or_domain": {"type": "string", "description": "IP 地址或可疑域名"},
                    "alert_time": {"type": "string"},
                },
                "required": ["ip_or_domain"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "correlate_entity_kill_chain",
            "description": "对已确认的唯一归属账号或非共享单机 IP 执行多阶段 MITRE ATT&CK 攻击链关联，识别入向利用与出向外联构成的失陷闭环。",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "账号标识或非共享单主机 IP"},
                },
                "required": ["target"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_historical_reports",
            "description": "检索本地已生成的历史溯源报告与结构化证据库，获取某 IP、账号、MAC 或攻击签名的既有研判记录。",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "probe_wireless_ac_client",
            "description": "查询无线控制器（WLAN AC）终端快照，获取无线终端 MAC、接入 AP 位置标识、SSID、终端主机名与信号强度。",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip_or_mac": {"type": "string", "description": "终端 IP 或 MAC 地址"},
                    "alert_time": {"type": "string"},
                },
                "required": ["ip_or_mac"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "probe_environment_health",
            "description": "读取或刷新当前已固化的环境拓扑与数据源时效画像（data/environment_profile.json）。若处于未知新环境，请优先使用 discover_raw_endpoints 与 list_databases_and_tables 自由探索。",
            "parameters": {
                "type": "object",
                "properties": {
                    "refresh_live": {"type": "boolean", "description": "是否按当前环境配置重测表时效与 NAT 扇入熵"},
                },
            },
        },
    },
]

TOOL_DISPATCH: dict[str, Callable[..., ToolExecutionResult]] = {
    "classify_ip_role": tool_classify_ip_role,
    "trace_nat_session": tool_trace_nat_session,
    "probe_bras_session": tool_probe_bras_session,
    "probe_wireless_ac_client": tool_probe_wireless_ac_client,
    "trace_l2_switch_port": tool_trace_l2_switch_port,
    "probe_dns_footprint": tool_probe_dns_footprint,
    "correlate_entity_kill_chain": tool_correlate_kill_chain,
    "search_historical_reports": tool_search_historical_reports,
    "probe_environment_health": tool_probe_environment_health,
}


def execute_tool(name: str, args: dict[str, Any]) -> ToolExecutionResult:
    fn = TOOL_DISPATCH.get(name)
    if fn is None:
        return ToolExecutionResult(name, False, f"未知工具: {name}")
    try:
        return fn(**args)
    except Exception as exc:  # noqa: BLE001
        return ToolExecutionResult(name, False, f"工具执行异常 ({type(exc).__name__}): {exc}")
