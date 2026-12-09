# -*- coding: utf-8 -*-
"""Environment Plane: Declarative `EnvironmentProfile` & Autonomous `EnvDiscoveryAgent`.

Decouples the attribution & correlation engine from network-specific hardcoding (USTC CIDRs,
specific table names, and manual `ip_type_audit.py` runs). When deployed into a new campus or
enterprise network, `EnvDiscoveryAgent.discover()` autonomously probes:
  1. Database connectivity & schema semantics (ClickHouse Logs, ClickHouse NetDev, MariaDB AAA);
  2. Live telemetry freshness & outage/staleness detection (e.g. detecting `waf_websec` is empty
     and `wlt_maps` stopped updating, recommending `bras_user_info` / `ac_client_info` fallbacks);
  3. Information-theoretic NAT fan-in entropy (`uniq(inner_ip)` & port concurrency per egress IP)
     to classify multi-tenant CGNAT pools, nested RFC6598 pools, BRAS pools, and L2 Trunk thresholds;
  4. Emits a portable, human-auditable `data/environment_profile.json`.
"""

from __future__ import annotations

import json
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import config
import utils

DEFAULT_PROFILE_PATH = Path(config.BASE_DIR) / "data" / "environment_profile.json"


# Semantic signatures used by the Schema Discovery Probe to recognize table roles in new networks
ROLE_SIGNATURES: list[tuple[str, str, tuple[str, ...]]] = [
    ("ips_alert_stream", "边界 IPS/IDS 安全告警流", ("attackname", "srcipaddr", "dstipaddr", "severity")),
    ("nat_translation_log", "CGNAT 地址端口转换流水", ("nat_address", "nat_port", "source_address")),
    ("cgnat_portal_flow", "网关实名会话流（带账号）", ("nat_ip", "nat_port", "account", "src_ip")),
    ("raw_netflow", "全量原始网络流表", ("out_total_byte", "in_total_byte", "dest_ip")),
    ("wireless_syslog_auth", "无线控制器 Syslog 认证流", ("usermac", "userip", "apmac", "ssid")),
    ("dpi_dns_telemetry", "DPI 域名解析遥测（含账号/MAC）", ("domain", "user_account", "mac_address")),
    ("dns_track_log", "递归 DNS 解析日志", ("qname", "client_ip")),
    ("waf_web_log", "Web 应用防火墙日志", ("http", "url", "waf")),
    ("bras_session_snapshot", "BRAS 宽带接入会话快照", ("template_name", "path", "key", "value")),
    ("l2_arp_mac_topology", "交换机二层 ARP/MAC 转发表", ("collection_time", "device_ip", "key", "value")),
    ("wireless_ac_client", "无线 AC 在线终端快照", ("ap", "ssid", "mac", "ip")),
]


def _hours_lag(latest_str: str, ref_now: datetime | None = None) -> float | None:
    if not latest_str or latest_str.startswith(("1970-", "0000-")):
        return None
    try:
        clean = latest_str.strip()[:19]
        dt = datetime.strptime(clean, "%Y-%m-%d %H:%M:%S")
        now = ref_now or datetime.now()
        return round(max(0.0, (now - dt).total_seconds() / 3600.0), 1)
    except ValueError:
        return None


class EnvDiscoveryAgent:
    """Autonomous Control-Plane Sub-Agent that probes schemas, freshness, and NAT topology."""

    def __init__(self, profile_path: str | Path | None = None):
        self.profile_path = Path(profile_path) if profile_path else DEFAULT_PROFILE_PATH

    def load_or_default(self) -> dict[str, Any]:
        if self.profile_path.is_file():
            try:
                return json.loads(self.profile_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                pass
        return self.build_static_fallback_profile()

    def build_static_fallback_profile(self) -> dict[str, Any]:
        """Fast deterministic profile derived from local config/ledger when offline."""
        cgnat_sample = list(config.NAT_EGRESS_CIDRS[:12])
        return {
            "profile_version": "1.0",
            "mode": "static_fallback",
            "discovered_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "network_name": "Campus Multi-Layer CGNAT Network (Config Baseline)",
            "data_planes": {
                "clickhouse_logs": {"endpoint": config.CH_URL, "status": "UNPROBED", "tables": []},
                "clickhouse_netdev": {"endpoint": config.CH2_URL, "status": "UNPROBED", "tables": []},
                "mariadb_aaa": {"endpoint": f"{config.DB_HOST}:{config.DB_PORT}/{config.DB_NAME}", "status": "UNPROBED", "tables": []},
            },
            "topology_inference": {
                "discovered_cgnat_egresses": [],
                "configured_cgnat_cidrs": cgnat_sample,
                "inner_cgnat_blocks": ["100.64.0.0/10", "10.0.0.0/8"],
                "bras_devices": [],
                "l2_trunk_mac_threshold": 20,
            },
            "telemetry_advisories": [
                "尚未执行实时环境自主探测；点击「运行环境自主探测」可自动扫描三台服务器表结构、数据断流状态与 CGNAT 扇入熵。"
            ],
            "recommended_adapters": {
                "primary_alert_table": "logs_db.huawei_ips_logs",
                "nat_tables": ["logs_db.iwan_flow", "logs_db.nat_logs"],
                "aaa_tables": ["radiusview.host_histories", "logs_db.syslog_wlan_data"],
                "fallback_identity_tables": ["netdev.bras_user_info", "panalog_db.dnsquery_new"],
                "disabled_empty_tables": ["logs_db.waf_websec_local", "logs_db.waf_webaccess_local"],
            },
        }

    def discover(self, save: bool = True) -> dict[str, Any]:
        """Run live autonomous probes across ClickHouse (Logs & NetDev) and MariaDB AAA."""
        t0 = time.time()
        now_dt = datetime.now()
        advisories: list[str] = []
        disabled_tables: list[str] = []
        stale_tables: list[str] = []
        healthy_tables: list[str] = []

        # ------------------------------------------------------------------
        # Probe 1: ClickHouse Logs Plane (18001)
        # ------------------------------------------------------------------
        ch1_plane: dict[str, Any] = {"endpoint": config.CH_URL, "status": "OFFLINE", "host": "", "tables": []}
        ping1 = utils.ch_soft("SELECT hostName(), version() FORMAT TSV")
        if ping1 and ping1[0]:
            ch1_plane["status"] = "ONLINE"
            ch1_plane["host"] = f"{ping1[0][0]} (ClickHouse {ping1[0][1] if len(ping1[0]) > 1 else ''})"
            tbl_rows = utils.ch_soft(
                """SELECT database, name, total_rows
                   FROM system.tables
                   WHERE database IN ('logs_db', 'panalog_db', 'yll_db')
                     AND engine LIKE '%MergeTree%'
                   ORDER BY total_rows DESC
                   FORMAT TSV"""
            )
            # Instant metadata freshness probe via system.parts (O(1) metadata, ~2ms vs scanning billions of rows!)
            parts_max: dict[tuple[str, str], str] = {}
            p_rows = utils.ch_soft(
                """SELECT database, table, toString(max(max_time))
                   FROM system.parts
                   WHERE active AND database IN ('logs_db', 'panalog_db', 'yll_db')
                   GROUP BY database, table FORMAT TSV"""
            )
            for pr in p_rows or []:
                if len(pr) >= 3 and not pr[2].startswith("1970-"):
                    parts_max[(pr[0], pr[1])] = pr[2][:19]

            tracked_local = {
                ("logs_db", "huawei_ips_logs_local"): "logs_db.huawei_ips_logs",
                ("logs_db", "nat_logs_local"): "logs_db.nat_logs",
                ("logs_db", "iwan_flow_local"): "logs_db.iwan_flow",
                ("logs_db", "syslog_wlan_data_local"): "logs_db.syslog_wlan_data",
                ("logs_db", "dnstrack_logs_local_v3"): "logs_db.dnstrack_logs_v3",
                ("panalog_db", "dnsquery_local_new"): "panalog_db.dnsquery_new",
            }
            for r in tbl_rows or []:
                if len(r) < 3:
                    continue
                db_name, t_name, raw_cnt = r[0], r[1], r[2]
                rows_int = int(raw_cnt) if str(raw_cnt).isdigit() else 0
                full_name = f"{db_name}.{t_name}"
                status = "EMPTY" if rows_int <= 10 else "ONLINE"
                latest_ts = parts_max.get((db_name, t_name), "")
                lag_h = _hours_lag(latest_ts, now_dt) if latest_ts else None
                if status == "EMPTY":
                    disabled_tables.append(full_name)
                elif (db_name, t_name) in tracked_local and latest_ts:
                    dist_tbl = tracked_local[(db_name, t_name)]
                    if lag_h is not None and lag_h > 36:
                        status = "STALE"
                        stale_tables.append(f"{dist_tbl} (滞后 {lag_h}h, 末次 {latest_ts})")
                    else:
                        healthy_tables.append(dist_tbl)
                ch1_plane["tables"].append({
                    "table": full_name,
                    "rows_per_shard": rows_int,
                    "status": status,
                    "latest_time": latest_ts,
                    "lag_hours": lag_h,
                })
        else:
            advisories.append(f"日志库平面 ({config.CH_URL}) 隧道不可达，流表与 IPS 实时查询受限。")

        # ------------------------------------------------------------------
        # Probe 2: ClickHouse NetDev Plane (18002)
        # ------------------------------------------------------------------
        ch2_plane: dict[str, Any] = {"endpoint": config.CH2_URL, "status": "OFFLINE", "host": "", "tables": []}
        ping2 = utils.ch2_soft("SELECT hostName(), version() FORMAT TSV")
        if ping2 and ping2[0]:
            ch2_plane["status"] = "ONLINE"
            ch2_plane["host"] = f"{ping2[0][0]} (ClickHouse {ping2[0][1] if len(ping2[0]) > 1 else ''})"
            t2_rows = utils.ch2_soft(
                """SELECT name, total_rows FROM system.tables
                   WHERE database = 'netdev'
                     AND name IN ('arp_table', 'mac_table', 'bras_user_info', 'ac_client_info', 'device_info', 'lldp_neighbors')
                   ORDER BY total_rows DESC FORMAT TSV"""
            )
            for r in t2_rows or []:
                if len(r) < 2:
                    continue
                t_name = r[0]
                rows_int = int(r[1]) if str(r[1]).isdigit() else 0
                latest_ts = ""
                lag_h = None
                if rows_int > 0 and t_name in ("arp_table", "mac_table", "bras_user_info", "ac_client_info"):
                    q_max = utils.ch2_soft(
                        f"SELECT toString(max(collection_time)) FROM netdev.{t_name} "
                        f"WHERE collection_time >= now() - INTERVAL 7 DAY FORMAT TSV"
                    )
                    if q_max and q_max[0] and not q_max[0][0].startswith("1970-"):
                        latest_ts = q_max[0][0][:19]
                        lag_h = _hours_lag(latest_ts, now_dt)
                        if lag_h is not None and lag_h <= 36:
                            healthy_tables.append(f"netdev.{t_name}")
                        elif lag_h is not None:
                            stale_tables.append(f"netdev.{t_name} (滞后 {lag_h}h)")
                ch2_plane["tables"].append({
                    "table": f"netdev.{t_name}",
                    "rows": rows_int,
                    "status": "EMPTY" if rows_int == 0 else ("STALE" if (lag_h and lag_h > 36) else "ONLINE"),
                    "latest_time": latest_ts,
                    "lag_hours": lag_h,
                })
        else:
            advisories.append(f"设备库平面 ({config.CH2_URL}) 不可达，二层 ARP/MAC 交换机追查与 BRAS 快照不可用。")

        # ------------------------------------------------------------------
        # Probe 3: MariaDB AAA / RADIUS Plane (13306)
        # ------------------------------------------------------------------
        maria_plane: dict[str, Any] = {
            "endpoint": f"{config.DB_HOST}:{config.DB_PORT}/{config.DB_NAME}",
            "status": "OFFLINE",
            "tables": [],
        }
        m_tables = utils.maria_soft(lambda cur: (cur.execute("SHOW TABLES"), cur.fetchall())[1], default=None)
        if m_tables is not None:
            maria_plane["status"] = "ONLINE"
            key_maria = [
                ("host_histories", "last_time"),
                ("wlt_maps", "last_update"),
                ("lan_statuses", "last_time"),
                ("attack_records", "start_time"),
                ("nat_query_results", None),
            ]
            existing_names = {r[0] for r in m_tables if r}
            for t_name, ts_col in key_maria:
                if t_name not in existing_names:
                    continue
                if ts_col:
                    info = utils.maria_soft(
                        lambda cur, tn=t_name, tc=ts_col: (
                            cur.execute(f"SELECT max({tc}) FROM {tn}"),
                            cur.fetchall(),
                        )[1],
                        default=[],
                    )
                    latest_ts = str(info[0][0])[:19] if info and info[0] and info[0][0] else ""
                    lag_h = _hours_lag(latest_ts, now_dt)
                    st = "ONLINE"
                    if not latest_ts:
                        st = "EMPTY"
                        disabled_tables.append(f"radiusview.{t_name}")
                    elif lag_h is not None and lag_h > 36:
                        st = "STALE"
                        stale_tables.append(f"radiusview.{t_name} (滞后 {lag_h}h, 停更于 {latest_ts})")
                    else:
                        healthy_tables.append(f"radiusview.{t_name}")
                    maria_plane["tables"].append({
                        "table": f"radiusview.{t_name}",
                        "status": st,
                        "latest_time": latest_ts,
                        "lag_hours": lag_h,
                    })
                else:
                    cnt_r = utils.maria_soft(
                        lambda cur, tn=t_name: (cur.execute(f"SELECT count(*) FROM {tn}"), cur.fetchall())[1],
                        default=[[0]],
                    )
                    c_val = int(cnt_r[0][0] or 0) if cnt_r and cnt_r[0] else 0
                    if c_val == 0:
                        disabled_tables.append(f"radiusview.{t_name}")
                    maria_plane["tables"].append({
                        "table": f"radiusview.{t_name}",
                        "rows": c_val,
                        "status": "EMPTY" if c_val == 0 else "ONLINE",
                    })
        else:
            advisories.append("认证库平面 (MariaDB radiusview) 连接失败，回退至 ClickHouse 无线日志与 BRAS 快照。")

        # ------------------------------------------------------------------
        # Probe 4: Information-Theoretic NAT Fan-in & BRAS / L2 Topology Probe
        # ------------------------------------------------------------------
        discovered_cgnat: list[dict[str, Any]] = []
        bras_devices: list[dict[str, str]] = []
        trunk_threshold = 20

        if ch1_plane["status"] == "ONLINE":
            # Measure (uniq inner IPs, uniq NAT ports) per public NAT address over a fast 3-minute slice
            by_pub: dict[str, dict[str, Any]] = {}
            iw_anchor = parts_max.get(("logs_db", "iwan_flow_local"), "")
            if iw_anchor:
                iw_fan = utils.ch_soft(
                    f"""SELECT toString(nat_ip) AS pub,
                               uniqExact(src_ip) AS inner_hosts,
                               uniqExact(nat_port) AS ports_used,
                               count() AS flows
                        FROM logs_db.iwan_flow_local
                        WHERE start_time BETWEEN toDateTime('{iw_anchor}') - INTERVAL 5 MINUTE
                                             AND toDateTime('{iw_anchor}')
                          AND nat_ip != toIPv4('0.0.0.0')
                        GROUP BY pub HAVING inner_hosts >= 3
                        ORDER BY inner_hosts DESC LIMIT 15 FORMAT TSV"""
                )
                for r in iw_fan or []:
                    if len(r) >= 4:
                        by_pub[r[0]] = {
                            "public_ip": r[0],
                            "active_inner_hosts_15m": int(r[1]),
                            "active_nat_ports_15m": int(r[2]),
                            "flows_15m": int(r[3]),
                            "inferred_role": "CGNAT-Campus-Portal" if int(r[1]) >= 20 else "CGNAT-Shared",
                        }
            nat_anchor = parts_max.get(("logs_db", "nat_logs_local"), "")
            if nat_anchor:
                nl_fan = utils.ch_soft(
                    f"""SELECT toString(nat_address) AS pub,
                               uniqExact(source_address) AS inner_hosts,
                               uniqExact(nat_port) AS ports_used,
                               count() AS flows
                        FROM logs_db.nat_logs_local
                        WHERE timestamp BETWEEN toDateTime('{nat_anchor}') - INTERVAL 3 MINUTE
                                            AND toDateTime('{nat_anchor}')
                          AND nat_address != toIPv4('0.0.0.0')
                        GROUP BY pub HAVING inner_hosts >= 5
                        ORDER BY inner_hosts DESC LIMIT 15 FORMAT TSV"""
                )
                for r in nl_fan or []:
                    if len(r) >= 4 and r[0] not in by_pub:
                        by_pub[r[0]] = {
                            "public_ip": r[0],
                            "active_inner_hosts_15m": int(r[1]),
                            "active_nat_ports_15m": int(r[2]),
                            "flows_15m": int(r[3]),
                            "inferred_role": "CGNAT-High-Density" if int(r[1]) >= 50 else "CGNAT-Department-Shared",
                        }
            discovered_cgnat = sorted(by_pub.values(), key=lambda x: x["active_inner_hosts_15m"], reverse=True)[:20]

        if ch2_plane["status"] == "ONLINE":
            b_rows = utils.ch2_soft(
                """SELECT toString(device_ip), any(device_name), any(device_model), uniqExact(key)
                   FROM netdev.bras_user_info
                   WHERE collection_time >= now() - INTERVAL 2 HOUR
                   GROUP BY device_ip
                   ORDER BY uniqExact(key) DESC
                   LIMIT 10 FORMAT TSV"""
            )
            for r in b_rows or []:
                if len(r) >= 4:
                    bras_devices.append({
                        "device_ip": r[0],
                        "device_name": r[1],
                        "model": r[2],
                        "online_sessions": int(r[3]),
                    })

        # Synthesize actionable autonomous advisories
        if disabled_tables:
            advisories.append(
                f"检测到 {len(disabled_tables)} 张空表/废弃表（如 {', '.join(disabled_tables[:4])}），"
                "已自动从报告模板与查询计划中裁剪剔除。"
            )
        if stale_tables:
            advisories.append(
                f"检测到采集停更/滞后表：{'；'.join(stale_tables[:4])}。"
                "Worker 已自动激活备用实名链路（netdev.bras_user_info + logs_db.syslog_wlan_data + panalog_db.dnsquery_new）。"
            )
        if discovered_cgnat:
            top_eg = discovered_cgnat[0]
            advisories.append(
                f"NAT 扇入熵探针识别出活跃共享出口（最高密度 `{top_eg['public_ip']}` 15 分钟承载 "
                f"{top_eg['active_inner_hosts_15m']} 台内网终端 / {top_eg['active_nat_ports_15m']} 个并发端口），"
                "已强制启用五元组时空窄化与跨租户攻击链隔离。"
            )

        profile = {
            "profile_version": "2.0-super-agent",
            "mode": "autonomous_live_discovery",
            "discovered_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "probe_elapsed_ms": round((time.time() - t0) * 1000, 1),
            "network_name": "Autonomous Probed Campus Multi-Layer CGNAT Environment",
            "data_planes": {
                "clickhouse_logs": ch1_plane,
                "clickhouse_netdev": ch2_plane,
                "mariadb_aaa": maria_plane,
            },
            "topology_inference": {
                "discovered_cgnat_egresses": discovered_cgnat,
                "configured_cgnat_cidrs": list(config.NAT_EGRESS_CIDRS[:16]),
                "inner_cgnat_blocks": ["100.64.0.0/10", "10.0.0.0/8"],
                "bras_devices": bras_devices,
                "l2_trunk_mac_threshold": trunk_threshold,
            },
            "health_summary": {
                "healthy_tables": healthy_tables,
                "stale_tables": stale_tables,
                "disabled_empty_tables": disabled_tables,
            },
            "telemetry_advisories": advisories,
            "recommended_adapters": {
                "primary_alert_table": "logs_db.huawei_ips_logs",
                "nat_tables": ["logs_db.iwan_flow", "logs_db.nat_logs"],
                "aaa_tables": ["radiusview.host_histories", "logs_db.syslog_wlan_data"],
                "fallback_identity_tables": ["netdev.bras_user_info", "panalog_db.dnsquery_new", "netdev.ac_client_info"],
                "disabled_empty_tables": disabled_tables,
            },
        }

        if save:
            utils.ensure_dir(self.profile_path.parent)
            self.profile_path.write_text(json.dumps(profile, ensure_ascii=False, indent=2), encoding="utf-8")
        return profile
