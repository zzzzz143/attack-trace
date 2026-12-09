# -*- coding: utf-8 -*-
"""MITRE ATT&CK 战术映射、CGNAT 感知的跨阶段攻击链关联与高危优先排序引擎。

设计目标：
  1. 解决单事件聚合"只见树木不见森林"的问题：将离散 IPS 事件映射到标准
     MITRE ATT&CK Enterprise 战术阶段（Recon → Credential Access → Initial Access /
     Execution → Persistence → C2 → Lateral Movement → Exfiltration / Impact）；
  2. 严格遵守校园网 CGNAT 多租户边界（Fail-Closed）：
     - 绝不按共享 NAT 出口 IP（如 222.195.81.x、210.45.118.x）直接拼链，
       否则会把同一出口下几百名师生的无关告警拼成一条"伪 APT 攻击链"；
     - 仅在三类可信实体粒度上做跨阶段关联：
       a) `account:<username>`：已归因到同一真实账号的事件/报告；
       b) `host:<ip>`：确认非共享出口、非访客池的单机校园资产（连接其入向受击、
          校内横向移动与出向反连/挖矿/跳板外攻）；
       c) `nat_slot:<egress_ip>:<port>`：归因前同一共享出口端口在窄时间窗（±5min）内的连续行为。
  3. 产出可解释的攻击链定性（`archetype`）与综合高危优先级评分（`priority_score` / `priority_tier`），
     供 `main_orchestrator.py` 队列调度与可视化分析平台共用。
"""
from __future__ import annotations

import argparse
import json
import math
import sqlite3
import sys
from collections import defaultdict
from contextlib import closing
from dataclasses import dataclass, replace
from datetime import date
from pathlib import Path
from typing import Any, Iterable

import config
from alert_aggregation import load_roles, observed_role
import utils
from attck_semantics import match_behavior, signature_tokens


@dataclass(frozen=True)
class AttckStage:
    tactic_id: str
    tactic_name: str
    tactic_cn: str
    technique_id: str
    technique_name: str
    stage_order: int      # Kill-Chain 阶段序号 (1..7)
    lethality: int        # 单点杀伤力基准 (5..50)，区分远控/挖矿/RCE 与普通扫描/组网工具
    subkind: str          # rat_c2 | webshell | miner | exploit_rce | sqli_web | brute | tunnel_misuse | recon | dos | info_leak | other


# 低置信度泛化开发/协议误报特征（出向常由 curl/Python API/代码片段/UDP 正常业务触发，严禁拼成对外攻击链或跳板链）
_WEAK_DEV_HEURISTIC_KEYWORDS: tuple[str, ...] = (
    "curl_command_specifying_output",
    "generic_code_injection_attempt_with_python(rawheader)",
    "generic_os_command_bin-bash_injection_attempt",
    "command_injection_with_keyword_cat_attempt",
    "command_injection_with_keyword_echo_attempt",
    "generic_sql_injection_attack_via_if(rawheader)",
    "select_from_sql_injection_attacks(rawheader)",
    "suspicious_file_include_attack_via_windows_path_characteristics",
    "levelone_wbr-6012_denial_of_service",
    "v2board_1.6.1_unauthorized_access",
    "414_request",
)

# 纯 DNS 域名查询触发的被动规则（在公共递归 DNS 服务器上仅代表代转发查询，不代表服务器自身驻留木马）
_DNS_ONLY_SIG_KEYWORDS: tuple[str, ...] = (
    "dns_request_detected",
    "dns_query",
    "domain_mine_pool_dns",
)

# Technique/tactic pairs follow Enterprise ATT&CK v20.1. Stage order and risk
# are local scoring metadata and do not imply confirmed execution.
_STAGES = {
    "public_execution": AttckStage(
        "TA0001", "Initial Access", "公网应用利用(命令或代码)", "T1190", "Exploit Public-Facing Application", 3, 40, "exploit_rce"),
    "public_web_exploit": AttckStage(
        "TA0001", "Initial Access", "公网应用利用(Web)", "T1190", "Exploit Public-Facing Application", 3, 30, "sqli_web"),
    "internal_exploit": AttckStage(
        "TA0008", "Lateral Movement", "远程服务利用", "T1210", "Exploitation of Remote Services", 6, 40, "exploit_rce"),
    "credential_guessing": AttckStage(
        "TA0006", "Credential Access", "凭据访问(口令猜测)", "T1110", "Brute Force", 2, 24, "brute"),
    "external_scan": AttckStage(
        "TA0043", "Reconnaissance", "外部主动扫描", "T1595", "Active Scanning", 1, 10, "recon"),
    "internal_scan": AttckStage(
        "TA0007", "Discovery", "校内网络服务发现", "T1046", "Network Service Discovery", 1, 10, "recon"),
    "c2_channel": AttckStage(
        "TA0011", "Command and Control", "远控通信迹象", "", "", 5, 50, "rat_c2"),
    "application_c2": AttckStage(
        "TA0011", "Command and Control", "应用层远控通道", "T1071", "Application Layer Protocol", 5, 50, "rat_c2"),
    "web_shell": AttckStage(
        "TA0003", "Persistence", "Web Shell 迹象", "T1505.003", "Web Shell", 4, 48, "webshell"),
    "pool_session": AttckStage("", "", "矿池会话缺少远控证据", "", "", 0, 44, "miner"),
    "mining_work": AttckStage("", "", "算力提交缺少未经授权使用资源的证据", "", "", 0, 45, "miner"),
    "network_dos": AttckStage(
        "TA0040", "Impact", "网络拒绝服务", "T1498", "Network Denial of Service", 7, 18, "dos"),
    "tunnel": AttckStage("", "", "代理或组网流量", "", "", 0, 16, "tunnel_misuse"),
}
_UNMAPPED_STAGE = AttckStage("", "", "未映射", "", "", 0, 12, "other")
_DEV_HEURISTIC_STAGE = replace(_UNMAPPED_STAGE, tactic_cn="泛化开发/HTTP请求特征", lethality=8, subkind="dev_heuristic")
_WEB_SHELL_ATTEMPT = replace(_UNMAPPED_STAGE, tactic_cn="WebShell 访问尝试缺少已建立持久化的证据", subkind="webshell", lethality=31)
_WEB_PORTS = frozenset({80, 443, 591, 8000, 8008, 8080, 8081, 8443, 8888, 9000})
_REMOTE_SERVICE_PORTS = frozenset({22, 23, 135, 139, 445, 3389, 5985, 5986})
_POST_SUBKINDS = frozenset({"rat_c2", "miner", "webshell"})



def _is_valid_host_ip(ip_str: str) -> bool:
    addr = utils.parse_addr(ip_str)
    if addr is None:
        return False
    return not (addr.is_unspecified or addr.is_loopback or addr.is_multicast or str(addr) == "255.255.255.255")


def _external_subnet24(ip_str: str) -> str:
    addr = utils.parse_addr(ip_str)
    if addr is None or addr.version != 4:
        return ip_str
    parts = str(addr).split(".")
    return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"


_WELL_KNOWN_SERVER_PORTS: frozenset[int] = frozenset({
    20, 21, 22, 23, 25, 53, 80, 110, 143, 389, 443, 445,
    1433, 1521, 2375, 3306, 3389, 5432, 5900, 6379, 7001,
    8000, 8080, 8081, 8443, 8888, 9000, 9200, 27017,
})


def _port_int(val: Any) -> int:
    if val is None or val == "":
        return 0
    try:
        return int(str(val).strip().split(",")[0])
    except (TypeError, ValueError):
        return 0


def _is_dynamic_rotating_ip(ip_str: str) -> bool:
    """识别第 1 类动态 BRAS 拨号轮转公网地址（同一天内会在多个账号间回收，不可跨全天按 IP 硬绑同一人）。"""
    try:
        v = utils.ip_verdict(ip_str)
        return int(v.get("class_no") or 0) == 1 or "动态" in str(v.get("kind") or "")
    except Exception:
        return False


def _is_dns_only_alert(ev: dict[str, Any]) -> bool:
    low = str(ev.get("attack_name") or "").lower()
    if any(k in low for k in _DNS_ONLY_SIG_KEYWORDS):
        return True
    return _port_int(ev.get("dst_port")) == 53 or _port_int(ev.get("src_port")) == 53


def _is_server_response_packet(ev: dict[str, Any]) -> bool:
    """识别无状态 IPS 把校内服务器对外部扫描器的响应包（如 :22/:80 -> 外部高端口）反标为 OUTBOUND 的假象。"""
    if str(ev.get("direction") or "").upper() != "OUTBOUND":
        return False
    sport = _port_int(ev.get("src_port"))
    dport = _port_int(ev.get("dst_port"))
    return sport in _WELL_KNOWN_SERVER_PORTS and dport >= 1024 and sport != dport


def map_attck(attack_name: Any, direction: Any = None, dst_port: Any = None, *,
              src_port: Any = None, protocol: Any = None, application: Any = None) -> AttckStage:
    """Classify alert behavior, then validate the candidate against this flow."""
    name = str(attack_name or "")
    dir_up = str(direction or "").strip().upper()
    if dir_up == "OUTBOUND" and any(k in name.casefold() for k in _WEAK_DEV_HEURISTIC_KEYWORDS):
        return _DEV_HEURISTIC_STAGE

    tokens = signature_tokens(name)
    token_set = set(tokens)
    if not tokens or token_set & {"benign", "authorized"} or {"false", "positive"} <= token_set:
        return _UNMAPPED_STAGE

    behavior = match_behavior(tokens)
    if not behavior:
        return _UNMAPPED_STAGE
    if behavior == "tunnel":
        return _STAGES[behavior]

    dport = _port_int(dst_port)
    sport = _port_int(src_port)
    transport = str(protocol or "").strip().upper()
    app_tokens = set(signature_tokens(str(application or "")))
    event = {"attack_name": name, "direction": dir_up, "src_port": sport, "dst_port": dport}
    if dir_up not in {"INBOUND", "OUTBOUND", "INTERNAL", "EXTERNAL"}:
        return _UNMAPPED_STAGE
    if _is_server_response_packet(event):
        return _UNMAPPED_STAGE
    if behavior not in {"network_dos", "service_scan"} and (_is_dns_only_alert(event) or "dns" in app_tokens):
        return _UNMAPPED_STAGE

    has_web_app = bool(app_tokens & {"http", "https", "web"})
    web_context = transport in {"", "TCP", "6"} and (has_web_app or dport in _WEB_PORTS)

    if behavior in {"remote_execution", "web_exploit", "remote_service_exploit"}:
        if dir_up == "OUTBOUND" and (token_set & {"rawheader", "keyword"} or {"raw", "header"} <= token_set):
            return _DEV_HEURISTIC_STAGE
        if dir_up == "INTERNAL" and transport in {"TCP", "6"} and (
            web_context or dport in _REMOTE_SERVICE_PORTS or app_tokens & {"smb", "rdp", "rpc"}
        ):
            return _STAGES["internal_exploit"]
        if behavior in {"remote_execution", "web_exploit"} and web_context and dir_up != "INTERNAL":
            candidate = _STAGES["public_execution" if behavior == "remote_execution" else "public_web_exploit"]
            if dir_up == "OUTBOUND":
                return replace(candidate, stage_order=7, lethality=min(50, candidate.lethality + 8))
            return candidate
        return _UNMAPPED_STAGE

    if behavior == "service_scan":
        return _STAGES["internal_scan" if dir_up == "INTERNAL" else "external_scan"]
    if behavior == "web_shell":
        if not web_context:
            return _UNMAPPED_STAGE
        if token_set & {"attempt", "attempts", "probe"}:
            return _WEB_SHELL_ATTEMPT
    if behavior in {"credential_guessing", "pool_session", "mining_work"} and transport in {"UDP", "17", "ICMP", "1"}:
        return _UNMAPPED_STAGE
    if behavior == "c2_channel" and has_web_app and web_context:
        return _STAGES["application_c2"]
    return _STAGES[behavior]


def map_attck_event(event: dict[str, Any], default_direction: str = "") -> AttckStage:
    """Use the same available flow metadata for state rows and report evidence."""
    return map_attck(
        event.get("attack_name") or event.get("attack"),
        event.get("direction") or default_direction,
        event.get("dst_port"),
        src_port=event.get("src_port"),
        protocol=event.get("protocol"),
        application=event.get("application") or event.get("app"),
    )


def is_unblocked(action: Any) -> bool:
    """A recorded non-blocking action can support a chain; a missing action cannot."""
    act = str(action or "").strip().lower()
    return bool(act) and not any(act.startswith(b.lower()) for b in config.BLOCKING_ACTIONS)


def _is_outbound_post(event: dict[str, Any], stage: AttckStage) -> bool:
    return (stage.subkind in _POST_SUBKINDS and str(event.get("direction") or "").upper() == "OUTBOUND"
            and is_unblocked(event.get("action")))


def entity_keys_for_event(ev: dict[str, Any], ip_to_account: dict[str, str] | None = None) -> list[str]:
    """提取一条事件可安全参与攻击链聚合的『校内实体键』，严禁在共享 NAT 出口或无效地址上裸聚。"""
    keys: list[str] = []
    direction = str(ev.get("direction") or "").upper()
    src_ip = str(ev.get("src_ip") or "").strip()
    dst_ip = str(ev.get("dst_ip") or "").strip()
    at = ev.get("last_seen")
    mode = ev.get("identity_mode")
    if mode:
        scope = str(ev.get("identity_scope") or "")
        if direction in ("OUTBOUND", "INTERNAL") and _is_valid_host_ip(src_ip) and scope:
            if mode in ("stable", "lease"):
                keys.append(f"host:{src_ip}#{scope}")
            elif mode == "nat" and scope.startswith("span:") and _port_int(ev.get("identity_port")):
                keys.append(f"nat_slot:{src_ip}:{ev['identity_port']}#{scope}")
        if direction in ("INBOUND", "INTERNAL") and _is_valid_host_ip(dst_ip):
            roles = load_roles(config.BASE_DIR)
            first = observed_role(roles,dst_ip,ev.get("first_seen") or at)
            last = observed_role(roles,dst_ip,at)
            if first==last and first[0]=="stable":
                keys.append(f"host:{dst_ip}#{first[1]}")
        return list(dict.fromkeys(keys))

    acct = str(ev.get("_account") or "").strip()
    if acct and acct.upper() not in ("N/A", "NONE", "NULL", "-"):
        keys.append(f"account:{acct}")

    if direction == "INBOUND" and dst_ip and _is_valid_host_ip(dst_ip):
        if not utils.is_shared_nat(dst_ip, at) and not utils.is_guest_nat(dst_ip):
            if acct:
                pass
            elif ip_to_account and dst_ip in ip_to_account:
                keys.append(f"account:{ip_to_account[dst_ip]}")
            elif not _is_dynamic_rotating_ip(dst_ip):
                keys.append(f"host:{dst_ip}")
    elif direction == "OUTBOUND" and src_ip and _is_valid_host_ip(src_ip):
        if not utils.is_shared_nat(src_ip, at) and not utils.is_guest_nat(src_ip):
            if acct:
                pass  # 已绑定实名账号，不再额外复制一条镜像 host 链
            elif ip_to_account and src_ip in ip_to_account:
                keys.append(f"account:{ip_to_account[src_ip]}")
            elif not _is_dynamic_rotating_ip(src_ip):
                keys.append(f"host:{src_ip}")
        elif not utils.is_guest_nat(src_ip):
            id_port = _port_int(ev.get("identity_port"))
            fallback_port = _port_int(ev.get("src_port")) if int(ev.get("src_port_count") or 1) <= 1 else 0
            port = id_port or fallback_port
            if port > 0 and not acct:
                keys.append(f"nat_slot:{src_ip}:{port}")
    elif direction == "INTERNAL":
        for ip in (src_ip, dst_ip):
            if ip and _is_valid_host_ip(ip) and not utils.is_shared_nat(ip, at) and not utils.is_guest_nat(ip):
                if acct:
                    continue
                if ip_to_account and ip in ip_to_account:
                    keys.append(f"account:{ip_to_account[ip]}")
                elif not _is_dynamic_rotating_ip(ip):
                    keys.append(f"host:{ip}")
    return list(dict.fromkeys(keys))


def _ts_epoch(raw: Any) -> float | None:
    if not raw:
        return None
    try:
        return utils.parse_ts(str(raw)).timestamp()
    except Exception:
        return None


def _classify_chain(events: list[dict[str, Any]], stages: list[AttckStage]) -> tuple[str, str, int]:
    """严格因果与去伪的攻击链定性 (archetype, 中文标签, 链式加分)。

    反硬凑铁律：
      1) `compromise_closed_loop`（失陷闭环）要求：
         - 存在**未阻断（Permit）**的入向利用/爆破/Webshell 事件；
         - 存在**未阻断（Permit）**的出向真实远控/挖矿/后门事件（非纯 DNS 递归代转发，且非日常 ZeroTier/FRP 组网工具）；
         - 满足时间因果序：最早未阻断入向攻击时间 <= 最晚出向失陷外联时间。
      2) 日常内网穿透工具（ZeroTier/FRP/Socks5）绝不与互联网背景扫描硬凑成失陷闭环；仅当伴随真实木马/挖矿载荷时作为多阶段驻留环节。
      3) 泛化开发 HTTP 误报（`dev_heuristic`）绝不拼成对外攻击链或跳板链。
    """
    dirs = {str(e.get("direction") or "").upper() for e in events}
    subkinds = {s.subkind for s in stages}
    tactics = {s.tactic_id for s in stages}
    has_unblocked_high = any(
        is_unblocked(e.get("action")) and s.lethality >= 35
        for e, s in zip(events, stages)
    )

    # 未阻断的入向实质攻击（已 Drop/Reset 的背景扫描不能导致主机失陷！）
    unblocked_inbound = [
        (e, s) for e, s in zip(events, stages)
        if str(e.get("direction") or "").upper() == "INBOUND"
        and is_unblocked(e.get("action"))
        and s.subkind in ("exploit_rce", "sqli_web", "brute", "webshell")
    ]
    # 未阻断的出向真实后渗透载荷（排除纯 DNS 域名代转发、服务器响应包反标与日常组网工具）
    unblocked_outbound_post = [(e, s) for e, s in zip(events, stages) if _is_outbound_post(e, s)]
    # 未阻断的出向实质对外漏洞利用/爆破（排除服务器响应包反标与 curl/RawHeader/echo/cat 开发误报）
    unblocked_outbound_attack = [
        (e, s) for e, s in zip(events, stages)
        if str(e.get("direction") or "").upper() == "OUTBOUND"
        and is_unblocked(e.get("action"))
        and s.subkind in ("exploit_rce", "sqli_web", "brute")
        and not _is_server_response_packet(e)
    ]

    # 校验入向→出向时间因果序 (t_in_first <= t_out_last + 60s 钟表容差)
    def _has_causal_order(in_pairs: list[tuple[dict[str, Any], AttckStage]],
                          out_pairs: list[tuple[dict[str, Any], AttckStage]]) -> bool:
        if not in_pairs or not out_pairs:
            return False
        t_in = [t for e, _ in in_pairs if (t := _ts_epoch(e.get("first_seen") or e.get("last_seen"))) is not None]
        t_out = [t for e, _ in out_pairs if (t := _ts_epoch(e.get("last_seen") or e.get("first_seen"))) is not None]
        if not t_in or not t_out:
            return False
        return min(t_in) <= max(t_out) + 60.0

    # 档位 1：严格因果双向失陷闭环（入向未阻断渗透在前 -> 出向真实木马/挖矿在后）
    if unblocked_inbound and unblocked_outbound_post and _has_causal_order(unblocked_inbound, unblocked_outbound_post):
        bonus = 460 + 40 * len(tactics) + (60 if has_unblocked_high else 0)
        return "compromise_closed_loop", "失陷闭环（入向未阻断利用→出向远控/挖矿）", min(bonus, 680)

    # 档位 2：校内主机自身发出真实远控木马 / 插件注入 / 算力挖矿多步驻留（如钓鱼木马上线+注入、矿池握手+提交）
    if unblocked_outbound_post:
        post_stages = {(s.tactic_id, s.subkind) for _, s in unblocked_outbound_post}
        bonus = 380 + 35 * len(post_stages) + (50 if has_unblocked_high else 0)
        if len(post_stages) >= 2:
            return "active_post_exploitation", "活跃失陷驻留链（多步远控/注入/算力挖矿）", min(bonus + 60, 620)
        return "high_lethality_post", "单阶段高危失陷外联", min(bonus, 520)

    # 档位 3：严格因果失陷跳板闭环（入向未阻断受击在前 -> 对外发起真实 CVE 利用/爆破在后，且跨越 >=2 战术）
    if (
        unblocked_inbound
        and unblocked_outbound_attack
        and len(tactics) >= 2
        and _has_causal_order(unblocked_inbound, unblocked_outbound_attack)
    ):
        bonus = 350 + 30 * len(tactics)
        return "compromised_pivot", "失陷跳板闭环（入向受击→对外发起攻击）", min(bonus, 560)

    # 档位 4：校内横向移动链（存在 INTERNAL 横向实质攻击且跨越 >=2 阶段）
    if (
        len(tactics) >= 2
        and any(
            str(e.get("direction") or "").upper() == "INTERNAL"
            and s.tactic_id == "TA0008" and is_unblocked(e.get("action"))
            for e, s in zip(events, stages)
        )
    ):
        bonus = 320 + 30 * len(tactics)
        return "lateral_movement", "校内横向移动链", min(bonus, 520)

    # 档位 5：纯入向多阶段同源渗透尝试（调用方已按同一外部攻击源 /24 隔离，且须含未阻断高危阶段）
    if "INBOUND" in dirs and not (dirs & {"OUTBOUND", "INTERNAL"}):
        has_unblocked_substantive = any(
            is_unblocked(e.get("action")) and s.subkind in ("rat_c2", "webshell", "miner", "exploit_rce", "sqli_web")
            for e, s in zip(events, stages)
        )
        if len(tactics) >= 2 and has_unblocked_substantive:
            if subkinds & {"rat_c2", "webshell", "miner"}:
                bonus = 180 + 25 * len(tactics) + (30 if has_unblocked_high else 0)
                return "inbound_implant_attempt", "同源多阶段高危植入尝试（未见回连）", min(bonus, 320)
            bonus = 110 + 25 * len(tactics)
            return "multi_stage_intrusion", "同源多阶段渗透尝试", min(bonus, 250)

    # 档位 6：校内源对外多阶段真实攻击（排除开发误报后，仍同时具备如口令爆破+漏洞利用 >=2 个真实战术阶段）
    if unblocked_outbound_attack and len(tactics) >= 2 and len(unblocked_outbound_attack) >= 2:
        atk_tactics = {s.tactic_id for _, s in unblocked_outbound_attack}
        if len(atk_tactics) >= 2:
            bonus = 210 + 25 * min(len(unblocked_outbound_attack), 6)
            return "outbound_attacker", "校内源多阶段对外攻击", min(bonus, 380)

    if subkinds & {"exploit_rce"}:
        return "single_stage_exploit", "单阶段高危漏洞利用", 110 if has_unblocked_high else 70

    if subkinds <= {"tunnel_misuse", "dev_heuristic"}:
        return "policy_misuse", "日常组网工具/开发流量", 0

    return "single_stage", "单阶段安全事件", 20


def correlate_events(
    events: Iterable[dict[str, Any]],
    account_by_fp: dict[str, str] | None = None,
    static_ip_to_account: dict[str, str] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """对事件集合执行严格因果、防背景噪声拼盘的跨阶段攻击链关联。

    关键反硬凑设计：
      1) 纯入向扫描/利用绝不把全球不同僵尸网络的背景流量按受害 IP 强行拼成一条链：
         当校内资产没有出向真实失陷回连时，入向事件按 `(校内目标, 外部攻击源 /24)` 分桶，只有同一外部攻击源连续实施 >=2 个战术阶段才成链；
      2) 攻击链列表 `chains` 严格要求命中 **>=2 个不同战术阶段**（或同一实名终端出现 >=2 种不同远控/挖矿后渗透动作），剔除 `stage_count==1` 的单点告警冒充攻击链；
      3) 共享出口未归因的临时 `nat_slot` 仅保留确凿多步远控/挖矿失陷链，不再因浏览器并发 HTTP 误报成链。
    """
    ev_list = list(events)
    acct_fp = account_by_fp or {}
    merged_ip_acct: dict[str, str] = dict(static_ip_to_account or {})

    # 预扫当批非共享、非动态轮转的单机 IP：若整批中该 IP 仅唯一关联一个实名账号，则将其入向/出向统一汇聚到该账号桶，防止双向闭环被拆成 host 与 account 两半
    batch_ip_accts: dict[str, set[str]] = defaultdict(set)
    normalized_evs: list[dict[str, Any]] = []
    for ev in ev_list:
        fp = str(ev.get("fingerprint") or "")
        if fp and fp in acct_fp and not ev.get("_account"):
            ev = {**ev, "_account": acct_fp[fp]}
        normalized_evs.append(ev)
        if ev.get("identity_mode"):
            continue
        acct = str(ev.get("_account") or "").strip()
        if acct and acct.upper() not in ("N/A", "NONE", "NULL", "-"):
            d_up = str(ev.get("direction") or "").upper()
            cand_ip = str(ev.get("src_ip") if d_up == "OUTBOUND" else (ev.get("dst_ip") if d_up == "INBOUND" else "") or "").strip()
            if (
                cand_ip
                and _is_valid_host_ip(cand_ip)
                and not utils.is_shared_nat(cand_ip, ev.get("last_seen"))
                and not utils.is_guest_nat(cand_ip)
                and not _is_dynamic_rotating_ip(cand_ip)
            ):
                batch_ip_accts[cand_ip].add(acct)
    for cip, aset in batch_ip_accts.items():
        if len(aset) == 1 and cip not in merged_ip_acct:
            merged_ip_acct[cip] = next(iter(aset))
        elif len(aset) > 1:
            merged_ip_acct.pop(cip, None)

    raw_buckets: dict[str, list[tuple[dict[str, Any], AttckStage]]] = defaultdict(list)
    stage_of_fp: dict[str, AttckStage] = {}

    for ev in normalized_evs:
        fp = str(ev.get("fingerprint") or "")
        st = map_attck_event(ev)
        if fp:
            stage_of_fp[fp] = st
        if not st.tactic_id:
            continue
        for key in entity_keys_for_event(ev, ip_to_account=merged_ip_acct):
            raw_buckets[key].append((ev, st))

    # 1) 拆分超过时间容差的 nat_slot 桶（按区间 [t_start, t_end] 聚类）；2) 对无出向失陷信号的宿主桶，将纯入向背景流量按外部攻击源 /24 拆分开！
    refined_buckets: dict[str, list[tuple[dict[str, Any], AttckStage]]] = {}
    tol = int(getattr(config, "NAT_MATCH_TOLERANCE", 300))

    for key, items in raw_buckets.items():
        if key.startswith("nat_slot:"):
            if len(items) <= 1:
                refined_buckets[key] = items
                continue
            items_sorted = sorted(
                items,
                key=lambda x: (
                    _ts_epoch(x[0].get("first_seen") or x[0].get("last_seen")) or 0.0,
                    _ts_epoch(x[0].get("last_seen") or x[0].get("first_seen")) or 0.0,
                ),
            )
            cluster_idx = 0
            cur: list[tuple[dict[str, Any], AttckStage]] = []
            cluster_max_end: float | None = None
            for item in items_sorted:
                t_start = _ts_epoch(item[0].get("first_seen") or item[0].get("last_seen"))
                t_end = _ts_epoch(item[0].get("last_seen") or item[0].get("first_seen"))
                if cur and t_start is not None and cluster_max_end is not None and (t_start - cluster_max_end) > tol:
                    refined_buckets[f"{key}#{cluster_idx}"] = cur
                    cluster_idx += 1
                    cur = []
                    cluster_max_end = None
                cur.append(item)
                if t_end is not None:
                    cluster_max_end = t_end if cluster_max_end is None else max(cluster_max_end, t_end)
            if cur:
                refined_buckets[f"{key}#{cluster_idx}"] = cur
            continue

        # 检查该校内实体是否存在未阻断的出向真实失陷/实质外攻或横向移动
        has_active_out_or_lat = any(
            (
                str(e.get("direction") or "").upper() == "OUTBOUND"
                and is_unblocked(e.get("action"))
                and s.subkind in ("rat_c2", "miner", "webshell", "exploit_rce", "sqli_web", "brute")
                and not _is_dns_only_alert(e)
                and not _is_server_response_packet(e)
            )
            or (str(e.get("direction") or "").upper() == "INTERNAL" and s.tactic_id == "TA0008"
                and is_unblocked(e.get("action")))
            for e, s in items
        )

        if has_active_out_or_lat:
            # 保留双向因果评估桶，但剔除已被 Drop/Reset 阻断的无关入向背景杂音以免污染时间线展示
            kept = [
                (e, s) for e, s in items
                if str(e.get("direction") or "").upper() != "INBOUND" or is_unblocked(e.get("action"))
            ]
            refined_buckets[key] = kept if kept else items
        else:
            # 纯受击资产（或仅有 ZeroTier/FRP 日常组网流量）：按外部攻击源 /24 分桶，绝不把全球无关扫描器拼成伪多步链！
            in_by_attacker: dict[str, list[tuple[dict[str, Any], AttckStage]]] = defaultdict(list)
            non_inbound: list[tuple[dict[str, Any], AttckStage]] = []
            for e, s in items:
                if str(e.get("direction") or "").upper() == "INBOUND" and e.get("src_ip"):
                    atk_net = _external_subnet24(str(e.get("src_ip")))
                    in_by_attacker[atk_net].append((e, s))
                else:
                    non_inbound.append((e, s))
            for atk_net, sub_items in in_by_attacker.items():
                refined_buckets[f"{key}@from:{atk_net}"] = sub_items
            if non_inbound:
                refined_buckets[f"{key}@local"] = non_inbound

    chains: list[dict[str, Any]] = []
    best_for_fp: dict[str, dict[str, Any]] = {}

    for raw_key, items in refined_buckets.items():
        evs = [x[0] for x in items]
        sts = [x[1] for x in items]
        archetype, label, bonus = _classify_chain(evs, sts)
        display_items = items
        if archetype == "active_post_exploitation":
            display_items = [(e, s) for e, s in items if _is_outbound_post(e, s)]

        tactics_ordered = []
        seen_tac = set()
        for _, s in sorted(display_items, key=lambda x: (x[1].stage_order, str(x[0].get("first_seen") or ""))):
            tac_tag = f"{s.tactic_id}:{s.technique_id}:{s.tactic_cn}"
            if tac_tag not in seen_tac:
                seen_tac.add(tac_tag)
                tactics_ordered.append({
                    "tactic_id": s.tactic_id,
                    "tactic_name": s.tactic_name,
                    "tactic_cn": s.tactic_cn,
                    "technique_id": s.technique_id,
                    "stage_order": s.stage_order,
                })

        distinct_tactic_ids = {t["tactic_id"] for t in tactics_ordered}
        base_key = raw_key.split("@")[0].split("#")[0]
        attacker_scope = raw_key.split("@from:")[1] if "@from:" in raw_key else ""
        entity_type, _, entity_val = base_key.partition(":")

        directions = sorted({str(e.get("direction") or "") for e, _ in display_items if e.get("direction")})
        max_base = max((int(e.get("risk_score") or 0) for e, _ in display_items), default=0)
        max_lethality = max((s.lethality for _, s in display_items), default=0)
        total_hits = sum(int(e.get("event_count") or 1) for e, _ in display_items)
        first_seen = min((str(e.get("first_seen") or e.get("last_seen") or "") for e, _ in display_items), default="")
        last_seen = max((str(e.get("last_seen") or "") for e, _ in display_items), default="")
        sevs = {str(e.get("severity") or "").upper() for e, _ in display_items}
        top_sev = "CRITICAL" if "CRITICAL" in sevs else ("HIGH" if "HIGH" in sevs else ("MEDIUM" if "MEDIUM" in sevs else "LOW"))

        chain_score = max_base + bonus + max_lethality
        chain_id = f"chain_{raw_key.replace(':', '_').replace('/', '_')}"

        # 严格多阶段门槛：
        # 1) 必须包含 >=2 个不同阶段/技术节点（len(tactics_ordered) >= 2），拒绝单点事件冒充“攻击链”；
        # 2) 临时端口槽位 nat_slot 仅保留确凿多步失陷驻留（active_post_exploitation / compromise_closed_loop）；
        # 3) 入向同源渗透尝试须跨越 >=3 个不同战术阶段（或含高危植入且 >=2 个战术），过滤普通“扫一下+试一下”的常规探测噪音。
        if entity_type == "nat_slot":
            is_meaningful_chain = (
                archetype in ("compromise_closed_loop", "active_post_exploitation")
                and len(tactics_ordered) >= 2
            )
        elif archetype in ("compromise_closed_loop", "active_post_exploitation", "compromised_pivot", "lateral_movement"):
            is_meaningful_chain = len(tactics_ordered) >= 2 and len(display_items) >= 2
        elif archetype == "inbound_implant_attempt":
            is_meaningful_chain = len(distinct_tactic_ids) >= 2 and len(display_items) >= 2
        elif archetype == "multi_stage_intrusion":
            is_meaningful_chain = len(distinct_tactic_ids) >= 3 and len(display_items) >= 3
        elif archetype == "outbound_attacker":
            is_meaningful_chain = len(distinct_tactic_ids) >= 2 and len(display_items) >= 3
        else:
            is_meaningful_chain = False

        if is_meaningful_chain:
            timeline = []
            for e, s in sorted(display_items, key=lambda x: str(x[0].get("first_seen") or x[0].get("last_seen") or ""))[:25]:
                timeline.append({
                    "fingerprint": e.get("fingerprint"),
                    "time": e.get("first_seen") or e.get("last_seen"),
                    "last_seen": e.get("last_seen"),
                    "direction": e.get("direction"),
                    "src_ip": e.get("src_ip"),
                    "src_port": e.get("identity_port") or e.get("src_port"),
                    "dst_ip": e.get("dst_ip"),
                    "dst_port": e.get("dst_port"),
                    "attack_name": e.get("attack_name"),
                    "severity": e.get("severity"),
                    "action": e.get("action"),
                    "event_count": e.get("event_count"),
                    "tactic_id": s.tactic_id,
                    "tactic_cn": s.tactic_cn,
                    "technique_id": s.technique_id,
                    "stage_order": s.stage_order,
                    "report_path": e.get("report_path"),
                })
            chains.append({
                "chain_id": chain_id,
                "entity_key": base_key,
                "entity_type": entity_type,
                "entity": f"{entity_val} ← {attacker_scope}" if attacker_scope else entity_val,
                "target_entity": entity_val,
                "attacker_scope": attacker_scope,
                "archetype": archetype,
                "archetype_label": label,
                "chain_score": chain_score,
                "chain_bonus": bonus,
                "top_severity": top_sev,
                "stage_count": len(tactics_ordered),
                "event_count": len(display_items),
                "raw_hit_count": total_hits,
                "directions": directions,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "tactics": tactics_ordered,
                "attacks": list(dict.fromkeys(str(e.get("attack_name") or "") for e, _ in display_items))[:10],
                "reports": list(dict.fromkeys(str(e.get("report_path")) for e, _ in display_items if e.get("report_path"))),
                "timeline": timeline,
            })

        for e, s in items:
            fp = str(e.get("fingerprint") or "")
            if not fp:
                continue
            use_chain = is_meaningful_chain and (archetype != "active_post_exploitation" or _is_outbound_post(e, s))
            eff_bonus = bonus if use_chain else 0
            eff_score = chain_score if use_chain else (int(e.get("risk_score") or 0) + s.lethality)
            cand = {
                "attck_tactic": s.tactic_id,
                "attck_tactic_cn": s.tactic_cn,
                "attck_technique": s.technique_id,
                "stage_order": s.stage_order,
                "lethality": s.lethality,
                "subkind": s.subkind,
                "chain_id": chain_id if use_chain else "",
                "archetype": archetype if use_chain else "single_stage",
                "archetype_label": label if use_chain else "单阶段安全事件",
                "chain_bonus": eff_bonus,
                "chain_score": eff_score,
                "stage_count": len(tactics_ordered) if use_chain else 1,
            }
            prev = best_for_fp.get(fp)
            if prev is None or cand["chain_score"] > prev["chain_score"]:
                best_for_fp[fp] = cand

    # 未映射或未入桶的告警仍保留自己的风险分及可用的战术标签。
    for ev in ev_list:
        fp = str(ev.get("fingerprint") or "")
        if fp and fp not in best_for_fp:
            s = stage_of_fp[fp]
            best_for_fp[fp] = {
                "attck_tactic": s.tactic_id,
                "attck_tactic_cn": s.tactic_cn,
                "attck_technique": s.technique_id,
                "stage_order": s.stage_order,
                "lethality": s.lethality,
                "subkind": s.subkind,
                "chain_id": "",
                "archetype": "external_or_isolated",
                "archetype_label": "校外或孤立事件",
                "chain_bonus": 0,
                "chain_score": int(ev.get("risk_score") or 0),
                "stage_count": int(bool(s.tactic_id)),
            }

    chains.sort(key=lambda c: (c["chain_score"], c["stage_count"], c["raw_hit_count"]), reverse=True)
    return chains, best_for_fp


def _report_row_exclusion(evidence: dict[str, Any], kind: str, source: str, row: dict[str, Any]) -> str:
    """Use the same entity scope as report claiming before attributing observed behavior."""
    seen = str(row.get("time") or row.get("last_seen") or row.get("first_seen") or "")
    src = str(row.get("src_ip") or "")
    dst = str(row.get("dst_ip") or "")
    subject = str(evidence.get("subject") or "")
    window = evidence.get("window") or []

    if kind in ("inbound", "lateral"):
        attacker = str(evidence.get("attacker") or "")
        if not attacker or not subject or not src or not dst:
            return "缺少攻击源或目标范围"
        if src != attacker or (dst != subject and dst not in (evidence.get("spread_merged") or [])):
            return "超出报告的攻击源或目标范围"
        if len(window) != 2 or not seen or not (str(window[0]) <= seen <= str(window[1])):
            return "超出报告时间窗或缺少时间证据"
    elif kind == "outbound" and source == "raw_alerts":
        # Older account reports may only have raw alerts and an explicit claim scope.
        if len(window) != 2 or not seen or not (str(window[0]) <= seen <= str(window[1])):
            return "出向告警缺少报告时间窗证据"
        claimed_ports = (evidence.get("nat_ports") or {}).get(src, [])
        if src and (src in (evidence.get("static_ips") or []) or str(row.get("src_port") or "") in map(str, claimed_ports)):
            return ""
        if src and src == evidence.get("claim_spans_ip") and any(
            len(span) >= 2 and str(span[0]) <= seen <= str(span[1]) for span in (evidence.get("claim_spans") or [])
        ):
            return ""
        return "出向告警缺少该账号的端口或时段证据"
    elif kind in ("unresolved", "device_only", "exhausted"):
        if evidence.get("is_nat_carrier") is not False:
            return "共享或未判定出口缺少可归属的端口范围"
        if not subject or src != subject or not seen or seen[:10] != str(evidence.get("alert_time") or "")[:10]:
            return "超出独立源当日范围或缺少源地址、时间"
    return ""


def rank_report(
    evidence: dict[str, Any],
    chain_info: dict[str, Any] | None = None,
    *,
    is_secondary_for_entity: bool = False,
    include_attck_audit: bool = False,
) -> dict[str, Any]:
    """四维乘性校准威胁评分模型（百分制 [0.0, 100.0]）：

    Score = clip_0_100( (W_chain + W_lethality + W_volume) * gamma_action * gamma_actionability )
      - W_chain (0~44): 跨阶段攻击链闭环度（同资产次要报告自动按 0.25 衰减，消除单 IP 霸榜）
      - W_lethality (0~38): ATT&CK 杀伤链阶段深度 + 设备告警等级
      - W_volume (0~18): 对数连续缩放的告警频次、外发流量与扩散广度（消除阶梯同分碰撞）
      - gamma_action: 旁路放行 (Permit 1.05) vs 全量边界阻断 (Drop 0.68)
      - gamma_actionability: 可落地处置度（实名/单机资产 1.0~1.06，多候选待判 0.76 不入 P0，穷尽孤立线索 0.48）
    """
    kind = str(evidence.get("kind") or "unknown")
    cat = str(evidence.get("category") or "other")
    tags = evidence.get("risk_tags") or []
    conf = str(evidence.get("confidence") or "none")

    base_source = "alerts_detail" if kind == "outbound" and evidence.get("alerts_detail") is not None else "raw_alerts"
    sources = [(name, evidence.get(name) or []) for name in (base_source, "merged_alert_details")]
    row_count = sum(len(rows) for _, rows in sources)

    stages: list[AttckStage] = []
    report_stages: list[AttckStage] = []
    severities: set[str] = set()
    unblocked_high = False
    unblocked_any = False
    blocked_rows_cnt = 0
    is_inbound_doc = kind in ("inbound", "lateral")
    dir_hint = str(evidence.get("direction") or {"inbound": "INBOUND", "lateral": "INTERNAL"}.get(kind, "OUTBOUND"))
    audit_groups: dict[str, dict[str, Any]] = {}
    audit_misses: dict[str, int] = defaultdict(int)
    audited_rows = 0

    for source, rows in sources:
        for row_index, r in enumerate(rows):
            if not isinstance(r, dict):
                continue
            aname = str(r.get("attack_name") or r.get("attack") or "")
            sev = str(r.get("severity") or "").upper()
            act = str(r.get("action") or "")
            if sev:
                severities.add(sev)
            st = map_attck_event(r, dir_hint)
            if aname:
                stages.append(st)
            if is_unblocked(act):
                unblocked_any = True
                if st.lethality >= 38 or sev == "CRITICAL":
                    unblocked_high = True
            elif act:
                blocked_rows_cnt += 1

            # Triage can use surrounding context. Report labels require in-scope evidence.
            if not aname:
                continue
            exclusion = _report_row_exclusion(evidence, kind, source, r)
            if not exclusion and st.tactic_id:
                report_stages.append(st)
            if not include_attck_audit:
                continue
            audited_rows += 1
            if exclusion:
                audit_misses[exclusion] += 1
                continue
            if not st.tactic_id:
                audit_misses[st.tactic_cn] += 1
                continue
            group = audit_groups.setdefault(st.tactic_id, {"rows": 0, "techniques": {}, "samples": []})
            group["rows"] += 1
            if st.technique_id:
                group["techniques"][st.technique_id] = st.technique_name
            if len(group["samples"]) >= 8:
                continue
            sample = {
                "signature": aname, "technique": st.technique_id, "source": source, "row": row_index + 1,
                "time": r.get("time") or r.get("last_seen") or r.get("first_seen"),
                "direction": str(r.get("direction") or dir_hint).strip().upper(),
                "direction_inferred": not bool(r.get("direction")),
                "src_ip": r.get("src_ip"), "dst_ip": r.get("dst_ip"),
                "src_port": r.get("src_port"), "dst_port": r.get("dst_port"),
                "protocol": r.get("protocol"), "application": r.get("application") or r.get("app"),
                "action": r.get("action"),
            }
            fields = ("signature", "technique", "direction", "dst_port", "application", "action")
            if not any(all(prior[f] == sample[f] for f in fields) for prior in group["samples"]):
                group["samples"].append(sample)

    max_lethality = max((s.lethality for s in stages), default=18 if cat == "intrusion" else 8)
    subkinds = {s.subkind for s in stages}
    tactics = []
    seen_t = set()
    for s in sorted(report_stages, key=lambda x: x.stage_order):
        if s.tactic_id and s.tactic_id not in seen_t:
            seen_t.add(s.tactic_id)
            tactics.append({"id": s.tactic_id, "cn": s.tactic_cn, "tech": s.technique_id, "order": s.stage_order})

    reasons: list[str] = []
    c_bonus = int((chain_info or {}).get("chain_bonus") or 0)
    c_arch = str((chain_info or {}).get("archetype") or "")
    c_label = str((chain_info or {}).get("archetype_label") or "")

    # 维度 1：跨阶段攻击链闭环分 W_chain (0 ~ 44)
    w_chain = 0.0
    if c_arch == "compromise_closed_loop":
        w_chain = 44.0
    elif c_arch in ("active_post_exploitation", "compromised_pivot"):
        w_chain = 38.0
    elif c_arch in ("lateral_movement", "high_lethality_post"):
        w_chain = 33.0
    elif c_bonus >= 150:
        w_chain = 18.0

    if w_chain > 0:
        if is_secondary_for_entity:
            w_chain *= 0.25
            reasons.append("同资产次要报告折叠降权")
        elif c_label:
            reasons.append(c_label)

    # 维度 2：ATT&CK 载荷杀伤力与厂商等级 W_lethality (0 ~ 38)
    if not is_inbound_doc and (subkinds & {"rat_c2", "webshell", "miner"}):
        w_lethal = 30.0
        reasons.append("校内源发出远控/后门/挖矿流量")
    elif not is_inbound_doc and "exploit_rce" in subkinds:
        w_lethal = 24.0
        reasons.append("校内源对外发起漏洞利用")
    elif is_inbound_doc and (subkinds & {"rat_c2", "webshell", "miner"}):
        w_lethal = 20.0
        reasons.append("遭外部高危后门/木马载荷试探")
    elif "exploit_rce" in subkinds:
        w_lethal = 18.5
        reasons.append("遭远程代码执行漏洞攻击")
    else:
        w_lethal = min(17.0, max_lethality * 0.40)

    if "CRITICAL" in severities:
        w_lethal += 8.0
        reasons.append("含 CRITICAL 告警")
    elif "HIGH" in severities:
        w_lethal += 4.0
        reasons.append("含 HIGH 告警")
    elif "MEDIUM" in severities:
        w_lethal += 1.5

    # 维度 3：连续对数规模分 W_volume (0 ~ 18)，消除同分台阶碰撞
    alert_total = max(
        int(evidence.get("alert_total") or 0),
        int(evidence.get("attack_rows") or 0),
        int(evidence.get("event_count") or 0),
        row_count,
    )
    out_bytes = int(evidence.get("total_out_bytes") or 0)
    out_mb = out_bytes / (1024.0 * 1024.0)
    spread_n = int(evidence.get("spread_targets") or evidence.get("dests") or 0)

    v_alerts = min(8.5, 2.1 * math.log1p(max(0, alert_total)))
    v_bytes = min(5.0, 0.85 * math.log1p(max(0.0, out_mb)))
    v_spread = min(4.5, 1.5 * math.log1p(max(0, spread_n)))
    w_vol = v_alerts + v_bytes + v_spread
    if out_bytes >= 500 * 1024 * 1024:
        reasons.append(f"大流量外发({out_bytes / 1024**3:.2f}GB)")
    if spread_n >= 10:
        reasons.append(f"广谱扩散({spread_n}目标)")

    # 乘子 1：边界阻断 vs 旁路放行校准 gamma_action
    all_blocked = bool(row_count) and not unblocked_any and blocked_rows_cnt > 0
    if unblocked_high:
        gamma_action = 1.06
        reasons.append("高危流量未拦截(Permit)")
    elif all_blocked:
        gamma_action = 0.68
        reasons.append("边界已全量阻断(Drop)")
    else:
        gamma_action = 1.0

    # 乘子 2：归因可行动性校准 gamma_actionability（无法追查的孤立出口告警绝不挤占 P0！）
    is_carrier = evidence.get("is_nat_carrier")
    if is_carrier is None and is_inbound_doc and evidence.get("subject"):
        is_carrier = bool(utils.ip_verdict(str(evidence.get("subject"))).get("shared"))

    is_actionable_entity = False
    if kind in ("outbound", "inbound", "lateral") and conf in ("exact", "port_scoped", "account_only"):
        gamma_act = 1.06
        is_actionable_entity = True
        reasons.append("已归因到具体账号")
    elif kind == "device_only":
        gamma_act = 1.02
        is_actionable_entity = True
        reasons.append("已定位物理设备/MAC")
    elif kind in ("inbound", "lateral") and is_carrier is not True:
        gamma_act = 0.96
        is_actionable_entity = True
    elif kind in ("inbound", "lateral") and is_carrier is True:
        gamma_act = 0.58
        reasons.append("共享出口未收敛到个人(降权)")
    elif kind == "unresolved":
        gamma_act = 0.76
        if is_carrier is False:
            gamma_act = 0.88
            is_actionable_entity = True
        else:
            reasons.append("共享出口多候选待判(降权)")
    elif kind == "exhausted":
        gamma_act = 0.48
        reasons.append("数据源穷尽无落点(降权)")
    else:
        gamma_act = 0.90

    raw_score = (w_chain + w_lethal + w_vol) * gamma_action * gamma_act

    # 纯违规组网工具（ZeroTier/FRP/BT）封顶压制在 P3 (<= 35.9)
    if cat == "misuse" and not (subkinds - {"tunnel_misuse"}) and c_arch not in ("compromise_closed_loop", "compromised_pivot"):
        raw_score = min(raw_score, 34.5)

    final_score = round(min(100.0, max(1.0, raw_score)), 1)

    # 金字塔四级分档（P0 严格要求：可落地处置实体 + 非同资产重复副件 + 真实失陷闭环/出向驻留/高危未拦截）
    is_true_compromise = (
        c_arch in ("compromise_closed_loop", "active_post_exploitation", "high_lethality_post", "compromised_pivot", "lateral_movement")
        or (not is_inbound_doc and bool(subkinds & {"rat_c2", "webshell", "miner"}))
    )
    if (
        not is_secondary_for_entity
        and is_actionable_entity
        and (
            (is_true_compromise and final_score >= 62.0)
            or ("CRITICAL" in severities and unblocked_high and final_score >= 68.0)
        )
    ):
        tier = "P0-紧急(失陷闭环/可处置高危)"
    elif final_score >= 48.0 or ("CRITICAL" in severities and not all_blocked):
        tier = "P1-高危(高危利用/待深挖)"
    elif final_score >= 35.0 and cat != "misuse":
        tier = "P2-中危(渗透探测/受阻扫描)"
    else:
        tier = "P3-低危(违规外联/背景噪声)"

    return {
        "priority_score": final_score,
        "priority_tier": tier,
        "priority_reasons": reasons[:4] or (tags[:2] if tags else ["常规研判"]),
        "tactics": tactics,
        "attck_audit": {
            "reviewed_rows": audited_rows,
            "unmapped_reasons": dict(sorted(audit_misses.items(), key=lambda item: -item[1])),
            "by_tactic": audit_groups,
        } if include_attck_audit else None,
        "chain_id": (chain_info or {}).get("chain_id") or "",
        "chain_label": c_label,
        "is_secondary": is_secondary_for_entity,
        "score_breakdown": {
            "w_chain": round(w_chain, 1),
            "w_lethality": round(w_lethal, 1),
            "w_volume": round(w_vol, 1),
            "gamma_action": gamma_action,
            "gamma_actionability": gamma_act,
        },
    }


def normalize_alert_date(value: Any) -> str:
    candidate = str(value or "")[:10]
    try:
        return date.fromisoformat(candidate).isoformat() if len(candidate) == 10 else ""
    except ValueError:
        return ""


def report_file_name(path: Any) -> str:
    return str(path or "").replace("\\", "/").rsplit("/", 1)[-1]


def report_batch_dates(conn: sqlite3.Connection) -> dict[str, str]:
    """Use the batch date recorded against a report, even if its alert crossed midnight."""
    days_by_name: dict[str, set[str]] = defaultdict(set)
    for path, raw_day in conn.execute(
        "SELECT DISTINCT report_path, alert_date FROM daily_events WHERE report_path IS NOT NULL AND report_path != ''"
    ):
        if day := normalize_alert_date(raw_day):
            days_by_name[report_file_name(path)].add(day)
    return {name: next(iter(days)) for name, days in days_by_name.items() if len(days) == 1}


def _date_from_report_Ancestors(path: str | Path) -> str:
    """若报告落在按日归档子目录（如 behavior_report/2026-12-07/inbound/xxx.md），提取该批次日期。"""
    p = Path(str(path or ""))
    for parent in (p.parent, p.parent.parent):
        if day := normalize_alert_date(parent.name):
            return day
    return ""


def iter_kind_sidecars(rep_root: Path, kind: str, alert_date: str | None = None) -> list[Path]:
    """兼容平铺目录 `behavior_report/<kind>/*.md.json` 与按日分目录 `behavior_report/YYYY-MM-DD/<kind>/*.md.json`。"""
    out: list[Path] = []
    seen: set[Path] = set()
    if not rep_root.is_dir():
        return out
    candidate_dirs: list[Path] = []
    if alert_date and normalize_alert_date(alert_date):
        candidate_dirs.append(rep_root / alert_date / kind)
        candidate_dirs.append(rep_root / kind)
    else:
        candidate_dirs.append(rep_root / kind)
        for child in sorted(rep_root.iterdir()):
            if child.is_dir() and normalize_alert_date(child.name):
                candidate_dirs.append(child / kind)
    for d in candidate_dirs:
        if not d.is_dir():
            continue
        for jf in sorted(d.glob("*.md.json")):
            rp = jf.resolve()
            if rp not in seen:
                seen.add(rp)
                out.append(jf)
    return out


def report_alert_date(evidence: dict[str, Any], path: str | Path, batch_dates: dict[str, str]) -> str:
    return (batch_dates.get(report_file_name(path), "")
            or _date_from_report_Ancestors(path)
            or normalize_alert_date(evidence.get("alert_date"))
            or normalize_alert_date(evidence.get("alert_time")))


def correlate_from_db(
    db_path: str | Path,
    alert_date: str | None = None,
    report_dir: str | Path | None = None,
    *,
    split_by_date: bool = False,
    batch_dates: dict[str, str] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Build event chains with optional isolation by the alert's processing date."""
    with closing(sqlite3.connect(Path(db_path).resolve().as_uri() + "?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        where = "WHERE direction != 'EXTERNAL'"
        if any(row[1]=="state" for row in conn.execute("PRAGMA table_info(daily_events)")):
            where += " AND coalesce(state,'') != 'archived'"
        params: list[Any] = []
        if alert_date:
            where += " AND alert_date = ?"
            params.append(alert_date)
        rows = [dict(r) for r in conn.execute(f"SELECT * FROM daily_events {where}", params)]
        if split_by_date and batch_dates is None:
            batch_dates = report_batch_dates(conn)
        acct_by_path: dict[str, str] = {}
        try:
            for r in conn.execute("SELECT account, report_path FROM account_reports"):
                if r["report_path"] and r["account"]:
                    acct_by_path[str(r["report_path"])] = str(r["account"])
        except sqlite3.OperationalError:
            pass

    static_ip_acct: dict[str, dict[str, str]] = defaultdict(dict)
    conflicted_ips: dict[str, set[str]] = defaultdict(set)
    rep_root = Path(report_dir or config.REPORT_DIR)
    for kind in ("outbound", "inbound"):
        for jf in iter_kind_sidecars(rep_root, kind, alert_date=alert_date if not split_by_date else None):
            try:
                ev = json.loads(jf.read_text(encoding="utf-8-sig"))
            except (OSError, ValueError):
                continue
            day = report_alert_date(ev, str(jf)[:-5], batch_dates or {}) if split_by_date else ""
            if split_by_date and not day:
                continue
            subject = str(ev.get("subject") or "").strip()
            if kind == "outbound" and subject:
                account = subject
                rpath = str(ev.get("report_path") or str(jf)[:-5])
                acct_by_path[rpath] = account
                acct_by_path[report_file_name(rpath)] = account
                ips = ev.get("static_ips") or []
            elif kind == "inbound" and ev.get("confidence") == "exact" and ev.get("is_nat_carrier") is not True:
                account = str((ev.get("victim_identity") or {}).get("username") or "").strip()
                ips = [subject]
            else:
                continue
            for value in ips:
                ip = str(value or "").strip()
                if not ip or not account or utils.is_shared_nat(ip) or utils.is_guest_nat(ip) or _is_dynamic_rotating_ip(ip):
                    continue
                owner = static_ip_acct[day].setdefault(ip, account)
                if owner != account:
                    conflicted_ips[day].add(ip)
    for day, conflicts in conflicted_ips.items():
        for ip in conflicts:
            static_ip_acct[day].pop(ip, None)

    acct_by_fp: dict[str, str] = {}
    for row in rows:
        rp = str(row.get("report_path") or "")
        if account := acct_by_path.get(rp) or acct_by_path.get(report_file_name(rp)):
            acct_by_fp[str(row["fingerprint"])] = account
    if not split_by_date:
        return correlate_events(rows, account_by_fp=acct_by_fp, static_ip_to_account=static_ip_acct.get(""))

    rows_by_day: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        if day := normalize_alert_date(row.get("alert_date")):
            rows_by_day[day].append(row)
    chains: list[dict[str, Any]] = []
    by_fp: dict[str, dict[str, Any]] = {}
    for day, batch in rows_by_day.items():
        day_chains, day_by_fp = correlate_events(batch, account_by_fp=acct_by_fp, static_ip_to_account=static_ip_acct.get(day))
        for chain in day_chains:
            chain["chain_id"] = f"{day}:{chain['chain_id']}"
            chain["alert_date"] = day
        for info in day_by_fp.values():
            if info["chain_id"]:
                info["chain_id"] = f"{day}:{info['chain_id']}"
        chains.extend(day_chains)
        by_fp.update(day_by_fp)
    chains.sort(key=lambda c: (c["chain_score"], c["stage_count"], c["raw_hit_count"]), reverse=True)
    return chains, by_fp


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="MITRE ATT&CK 攻击链关联与高危排序分析")
    parser.add_argument("--date", help="限定告警日期 YYYY-MM-DD")
    parser.add_argument("--top", type=int, default=15, help="展示前 N 条高危攻击链")
    parser.add_argument("--json", metavar="PATH", help="导出完整攻击链 JSON")
    args = parser.parse_args(argv)

    chains, _ = correlate_from_db(config.STATE_DB, alert_date=args.date)
    by_arch: dict[str, int] = defaultdict(int)
    for c in chains:
        by_arch[c["archetype_label"]] += 1

    print(f"=== 识别出跨阶段/高危攻击链共 {len(chains)} 条 ===")
    for k, v in sorted(by_arch.items(), key=lambda x: -x[1]):
        print(f"  - {k}: {v} 条")
    print(f"\n--- TOP {min(args.top, len(chains))} 高危攻击链 ---")
    for i, c in enumerate(chains[:args.top], 1):
        tacs = " → ".join(f"{t['tactic_id']}({t['tactic_cn']})" for t in c["tactics"])
        print(f"{i:>2}. [{c['chain_score']:>4}分 | {c['top_severity']:<8}] {c['entity_type']}:{c['entity']:<18} "
              f"| {c['archetype_label']} | {c['event_count']}个事件/{c['raw_hit_count']}次告警")
        print(f"    ATT&CK 路径: {tacs}")
        print(f"    典型手法:   {', '.join(c['attacks'][:3])}")

    if args.json:
        Path(args.json).write_text(json.dumps(chains, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\n[√] 已导出到 {args.json}")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())
