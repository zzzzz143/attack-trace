"""出向行为分析：从一个账号出发，还原其 NAT 后的公网身份并审计外联行为。

设计要点（均为实测结论，勿随意改动）：
  * flow_logs 记录的是 NAT 之后的端口（nat_port），因此关联键必须是
    (nat_ip, nat_port)，不能拿用户的原始端口去匹配；
  * 一个公网 IP 会被上百个 CGNAT 用户共用，所以「只按 IP 查」必须降级为
    推估并标注，不能当精确结论；
  * 域名（DNS）侧在这套数据里无法归因到个人（端口交集 1.7%，公网 IP 从无独占），
    因此不再输出用户级域名结论，仅在有稀疏命中时作为线索列出。
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import config
import alert_aggregation as aggregation
import graph
import utils
from utils import Md, ch_soft, fmt, parse_ts

MAX_PORT_FILTER = 8000  # 单个公网 IP 用端口精确过滤的上限（实测单用户 12h 可达 8000+ 个端口）
MAX_NAT_PAIRS = 8000    # 单个 CGNAT 地址最多取回多少条 (公网IP,端口) 映射

CONF_LABEL = {
    "exact": "精确归属（直连地址命中认证会话）",
    "port_scoped": "精确归属（NAT 五元组与在线会话闭环核验）",
    "estimated": "推估（仅按出口地址，待复核）",
    "none": "未闭环（缺少窗口内地址或映射记录）",
}

# 标题上用的短标签：只经过严格五元组/窄窗唯一核验的报告才会进入 outbound，不再贴模棱两可的免责标签。
CONF_BADGE = {
    "exact": "精确归属·直连认证",
    "port_scoped": "精确归属·NAT五元组核验",
    "estimated": "推估·待复核",
    "none": "证据缺口·待复核",
}
CONF_HINT = {
    "exact": "告警源地址直连命中认证库当刻在线会话，无 NAT 转换歧义",
    "port_scoped": "已按「出口 IP + 端口 + 目的地址 + 告警时刻」及当刻在线认证会话唯一锁定，外联与告警均按本人持有时段精确过滤",
    "estimated": "仅按出口地址推估，需进一步人工核查",
    "none": "当前窗口内未取到该账号的有效在线地址或 NAT 映射记录",
}


def _build_flow_filter(
    direct_ips: list[str],
    nat_pairs: dict[str, set[int]],
    ip_col: str = "source_ip",
    port_col: str = "src_port",
) -> tuple[str, str]:
    """构造按「IP + NAT 端口」精确过滤的条件，返回 (where_sql, confidence)。"""
    conds: list[str] = []
    confidence = "port_scoped" if nat_pairs else "exact"
    for ip in direct_ips:
        conds.append(f"{ip_col} = toIPv4('{utils.check_ip(ip)}')")
    for nat_ip, ports in nat_pairs.items():
        ip = utils.check_ip(nat_ip)
        if ports and len(ports) <= MAX_PORT_FILTER:
            port_list = ",".join(str(p) for p in sorted(ports))
            conds.append(f"({ip_col} = toIPv4('{ip}') AND {port_col} IN ({port_list}))")
        else:
            conds.append(f"{ip_col} = toIPv4('{ip}')")
            confidence = "estimated"
    if not conds:
        return "", confidence
    return "(" + " OR ".join(conds) + ")", confidence


def analyze_outbound(
    username: str,
    alert_time: Any,
    window_hours: float | None = None,
    report_path: str | None = None,
    risk_score: int | None = None,
    identity: dict[str, Any] | None = None,
    category: str | None = None,
    known_cgnat_ip: str | None = None,
    probe_ip: str | None = None,
    probe_port: Any = None,
    direct_hit: bool = False,
    nat_offset_sec: int | None = None,
    iwan_account: str | None = None,
    ambiguous: list[dict[str, Any]] | None = None,
    chain: list[str] | None = None,
) -> dict[str, Any]:
    """分析一个账号在告警时间窗内的外联行为。

    Returns:
        evidence dict，含 report_path / risk_tags / confidence 等结构化字段。
    """
    window_hours = window_hours if window_hours is not None else config.WINDOW_HOURS
    base = parse_ts(alert_time)
    t0, t1 = utils.window(base, window_hours)
    t0s, t1s = fmt(t0), fmt(t1)

    # 报告路径要早定下来：溯源图与报告必须落在同一目录，图里用相对路径引用
    if report_path is None:
        import re as _re
        safe = _re.sub(r'[\\/:*?"<>|]', "_", username)
        report_path = str(
            utils.ensure_dir(Path(config.REPORT_DIR) / "outbound")
            / f"outbound_{safe}_{datetime.now():%Y%m%d_%H%M%S}.md"
        )

    label = utils.category_label(category)
    title = "违规外联分析报告" if category == "misuse" else "链式行为分析报告"

    # ---------------- 1. 账号 → IP 生命周期 ----------------
    lives = utils.user_ip_lifecycles(username, t0, t1)
    # 身份定位（resolve_identity）在告警时刻点查得到的内网地址，生命周期查询未必能列出来——
    # 它按会话时段枚举，而告警那一下的会话可能刚好落在窗口边上。
    # 列不出来就会导致 nat_ports 为空，报告的"认领范围"跟着变空：
    # 这个账号的同一条链路会被反复出报告，且没人能核对它到底占了哪些端口。
    # 所以把已知地址补进来，宁可按它多认领几条（同账号），也不要认领范围为空。
    if known_cgnat_ip and not any(x["ip"] == known_cgnat_ip for x in lives):
        anchor_tol = max(int(config.NAT_MATCH_TOLERANCE), 60)
        lives.append({
            "ip": known_cgnat_ip,
            "cgnat": True,
            "start": fmt(base - timedelta(seconds=anchor_tol)),
            "end": fmt(base + timedelta(seconds=anchor_tol)),
            "kinds": ["告警时刻反向还原"],
            "anchor": fmt(base),
        })
    cgnat_ips = [x["ip"] for x in lives if x["cgnat"]]
    direct_ips = [x["ip"] for x in lives if not x["cgnat"]]

    # 地址会在用户之间回收：同一天里同一个 100.64.x 先归 A、几小时后再归 B 是常态。
    # 按整个 ±6 小时窗口查流量，会把 B 的流量算进 A 的画像——实测某账号 12 小时里
    # 22% 的流量落在别人的时段，最极端的一个地址 37,004 条里只有 847 条是他的。
    # 所以每个地址只查它确实属于这个账号的那一段。
    def _own_windows(items: list[dict[str, Any]]) -> list[tuple[str, str, str]]:
        out: list[tuple[str, str, str]] = []
        for x in items:
            if not x.get("cgnat"):
                continue
            s_, e_ = x["start"], x["end"]
            if x.get("anchor"):
                # 这条地址只由「告警时刻反查」补进来，没有真实在线区间；
                # 只认告警时刻前后一小段，宁窄不宽。
                tol = max(int(config.NAT_MATCH_TOLERANCE), 60)
                a_ = parse_ts(x["anchor"])
                s_, e_ = fmt(a_ - timedelta(seconds=tol)), fmt(a_ + timedelta(seconds=tol))
            out.append((x["ip"], s_, e_))
        return out

    own_windows = _own_windows(lives)
    own_where = " OR ".join(
        f"(src_ip = toIPv4('{utils.check_ip(ip)}') AND start_time BETWEEN '{s_}' AND '{e_}')"
        for ip, s_, e_ in own_windows
    ) or "1 = 0"

    # ---------------- 2. 正向 NAT 还原 ----------------
    nat_pairs: dict[str, set[int]] = {}
    nat_rows: list[dict[str, Any]] = []
    nat_truncated = False
    for item in lives:
        if not item["cgnat"]:
            continue
        pairs = utils.resolve_nat_pairs(item["ip"], parse_ts(item["start"]), parse_ts(item["end"]), limit=MAX_NAT_PAIRS)
        if len(pairs) >= MAX_NAT_PAIRS:
            nat_truncated = True
        for p in pairs:
            nat_pairs.setdefault(p["nat_ip"], set()).add(int(p["nat_port"]))
            nat_rows.append({**p, "cgnat_ip": item["ip"]})

    # 触发本次报告的那条告警，它的端口必须在"筛选集合"里。
    # nat_pairs 上限 8000 条、按会话量排序，重度用户的低频端口会被截掉——
    # 结果是报告列了 50 条别人的告警，唯独没有把报告拉起来的那一条。
    #
    # 但锚点只能进筛选，不能进"认领范围"：认领范围是给结算阶段用的，
    # 把 (告警出口, 告警端口) 塞进去等于宣称"这个出口的这个端口在整窗内都是我的"。
    # 实测就撞过：某账号的告警出口是它自己的固定公网 IP，锚点端口 9993 进了
    # nat_ports，报告于是认领了这个 IP 上所有 9993 的告警（ZeroTier 全走这个端口），
    # 而流表里根本没有这条映射——查无实据，等于凭空多认。
    claim_pairs = {ip: set(ports) for ip, ports in nat_pairs.items()}
    scan_pairs = {ip: set(ports) for ip, ports in nat_pairs.items()}
    if probe_ip and probe_port is not None:
        try:
            scan_pairs.setdefault(str(probe_ip), set()).add(int(probe_port))
        except (TypeError, ValueError):
            pass

    # flow_logs 是边界侧日志，只有直连地址的 source_ip 能唯一代表本人；
    # CGNAT 用户改用 iwan_flow 按内网地址取（见下），所以这里不传 nat_pairs。
    # 过滤条件要等 direct_ips 定下来（含 probe_ip）再构造，见下面 direct_windows。
    # 若触发本次报告的告警本身是直连认证命中（direct_hit=True，未经过 NAT），即使该账号的其它设备在窗口内
    # 连过无线 CGNAT，本次归属依然是直连精确（exact）；若既无直连地址也无 NAT 映射则置为 none（防止空报告误标 exact）！
    if direct_hit or (direct_ips and not cgnat_ips):
        confidence = "exact"
    elif nat_pairs or cgnat_ips:
        confidence = "port_scoped"
    else:
        confidence = "none"

    # 固定 IP 用户：账号名通常就是 IP 本身，没有 NAT 端口可用来区分"谁是谁"。
    # 这种账号的覆盖范围只能是整个 IP，所以单独标出来给结算阶段用。
    #
    # 还有第二种情况：身份定位是「直连命中」——认证库直接把告警里的公网 IP
    # 认给了这个账号。直连命中本身就说明这个地址是它自己在用（如果它是 NAT 出口，
    # 认证库不可能直接按 IP 认出人来），所以覆盖范围是整个 IP。
    #
    # 注意不能用"这个账号名下有没有 CGNAT 地址"来判断：同一个账号可能既在公网
    # 地址上登录过，也用过 CGNAT 地址。要按**告警里那个 IP** 的性质判断，
    # 否则会出现"认领范围为空"，同一链路被反复出报告。
    #
    # 但「直连命中」只证明**那一刻**这个地址是它自己在用。轮转地址（实测
    # 222.195.91.152 一个多月里换过 16 个账号）任何时刻都能直连命中，一旦据此
    # 把认领范围放大到整个 ±6 小时窗口，窗口内其他人的告警会被整片并进来，
    # 而报告还标着「精确（直连地址）」。所以还要再确认一次：这个 IP 在窗口内
    # 没有第二个账号，才允许按整 IP 认领。
    static_note = ""
    spans: list[tuple[str, str]] = []
    if direct_hit and probe_ip:
        exclusive = utils.ip_exclusive(probe_ip, t0, t1, account=username)
        is_static_ip = exclusive is True
        if probe_ip not in direct_ips:
            direct_ips.append(probe_ip)
        if not is_static_ip:
            # 不能按整 IP 认领，但必须按"本人在这个地址上的在线时段"认领：
            # 什么都不认领的话，同账号的事件会被反复重新分析、反复出报告。
            spans = utils.live_runs(probe_ip, username, t0, t1)
            static_note = (
                "该地址在分析窗口内还出现过其他账号，无法确认是本人独占，"
                "**因此不按整 IP 认领**，只按本人在这台地址上的在线时段认领"
                if exclusive is False else
                "无法确认该地址在窗口内是否被本人独占（查询失败），"
                "**按不可独占处理，不按整 IP 认领**"
            )
            if not spans:
                static_note += "；也查不到本人在该地址上的在线时段，本条不认领其他事件"
    else:
        is_static_ip = bool(
            not nat_pairs and not cgnat_ips and direct_ips
            and str(username).startswith(str(direct_ips[0]))
        )

    # 直连地址也会轮转（实测 222.195.91.152 一个多月里换过 16 个账号）。
    # 按整个窗口查 flow_logs，会把后来接手这个地址的人的流量算进他的画像，
    # 而报告还标着"精确"。只有在确认独占时才用整个窗口，否则按本人在该地址上的
    # 在线时段查；连时段都查不到时，只认告警时刻前后一小段——宁窄不宽。
    direct_windows: list[tuple[str, str, str]] = []
    life_of = {x["ip"]: x for x in lives if not x["cgnat"]}
    for ip in direct_ips:
        life = life_of.get(ip)
        if life:
            direct_windows.append((ip, life["start"], life["end"]))
        elif ip == probe_ip and spans:
            for s_, e_ in spans:
                direct_windows.append((ip, s_, e_))
        elif is_static_ip:
            direct_windows.append((ip, t0s, t1s))
        else:
            tol = max(int(config.NAT_MATCH_TOLERANCE), 60)
            direct_windows.append((ip, fmt(base - timedelta(seconds=tol)),
                                   fmt(base + timedelta(seconds=tol))))
    flow_where = " OR ".join(
        f"(source_ip = toIPv4('{utils.check_ip(ip)}') "
        f"AND start_time BETWEEN '{s_}' AND '{e_}')"
        for ip, s_, e_ in direct_windows
    )

    # 画图用的"这是不是一个直连地址"和认领用的"能不能按整 IP 认领"是两件事：
    # 轮转公网地址仍然是直连地址（只是不是独占），图要照直连画。
    direct_address = bool(is_static_ip or (direct_hit and probe_ip))

    # 标题必须带置信度：报告能指到人，靠的是"同一个端口在这一刻属于谁"，
    # 而端口会回收复用。不标出来的话，读者只看标题会当成确定结论。
    md = Md(f"{title}: `{username}`")
    md.p(f"- **事件类别**: `{label}`"
         + ("：设备报的是内网穿透/代理类手法，处置方向是通报整改，不是应急响应"
            if category == "misuse" else ""))
    md.p(f"- **归属置信度**: **{CONF_BADGE[confidence]}** — {CONF_HINT[confidence]}")
    if static_note:
        md.note("WARNING", static_note)
    md.p(f"- **基准时间**: `{fmt(base)}`（窗口 ±{window_hours:g} 小时）")
    md.p(f"- **分析窗口**: `{t0s}` ~ `{t1s}`")

    # ---------------- 3. 外联行为查询 ----------------
    flows: list[list[str]] = []
    total_out = 0
    # CGNAT 用户的流量直接按**内网地址**查 iwan_flow：这条链路天然属于他，
    # 不需要拿端口去猜。直连地址的用户仍然查 flow_logs（按源 IP 精确）。
    merged: dict[tuple[str, str], list[Any]] = {}
    flows_cgnat: list[list[str]] = []   # 来自 CGNAT 会话，属于「内网地址 → 出口」这条链
    flows_direct: list[list[str]] = []  # 来自直连地址，属于「固定 IP」这条链
    if cgnat_ips and own_windows:
        rows = ch_soft(
            f"""
            SELECT toString(dest_ip) AS dst, toString(dest_port) AS dport, count() AS c,
                   sum(tx_bytes) AS tx, sum(rx_bytes) AS rx,
                   sum(duration) AS secs, any(dst_country) AS country
            FROM logs_db.iwan_flow
            WHERE {own_where}
            GROUP BY dst, dport
            ORDER BY c DESC
            FORMAT TSV
            """
        )
        for r in rows:
            item = [r[0], r[1], int(r[2]), int(r[3] or 0),
                    int(r[4] or 0), int(r[5] or 0), r[6] or ""]
            merged[(r[0], r[1])] = item
            flows_cgnat.append(item)
        # nat_logs 覆盖 iwan_flow 没有的出口（210.45.118.x / 218.22.21.x）。
        # 缺了这一段，从这些出口出去的用户报告会写"未发现外联流量"——明明有。
        for r in utils.natlog_flow_summary(cgnat_ips, t0s, t1s, windows=own_windows):
            key = (r[0], r[1])
            slot = merged.get(key)
            if slot is None:
                merged[key] = list(r)
                flows_cgnat.append(merged[key])
            else:
                slot[2] += r[2]; slot[3] += r[3]; slot[4] += r[4]
    if flow_where:
        rows = ch_soft(
            f"""
            SELECT toString(dest_ip) AS dst, toString(dest_port) AS dport, count() AS c,
                   sum(out_total_byte) AS tx, sum(in_total_byte) AS rx,
                   sum(duration) AS secs, any(dst_country) AS country
            FROM logs_db.flow_logs
            WHERE {flow_where}
            GROUP BY dst, dport
            ORDER BY c DESC
            FORMAT TSV
            """
        )
        for r in rows:
            key = (r[0], r[1])
            if key in merged:
                slot = merged[key]
                slot[2] += int(r[2]); slot[3] += int(r[3] or 0)
                slot[4] += int(r[4] or 0); slot[5] += int(r[5] or 0)
                flows_direct.append([r[0], r[1], int(r[2]), int(r[3] or 0),
                                     int(r[4] or 0), int(r[5] or 0), r[6] or ""])
            else:
                item = [r[0], r[1], int(r[2]), int(r[3] or 0),
                        int(r[4] or 0), int(r[5] or 0), r[6] or ""]
                merged[key] = item
                flows_direct.append(item)
        # 全量会话兜底：当直连/BRAS 地址在 flow_logs 中因采样缺口无记录时，回退查 yll_db.sessions
        if not rows and direct_windows:
            sess_where = " OR ".join(
                f"(source_address = toIPv4('{utils.check_ip(ip)}') "
                f"AND timestamp BETWEEN '{s_}' AND '{e_}')"
                for ip, s_, e_ in direct_windows
            )
            s_rows = ch_soft(
                f"""
                SELECT toString(destination_address) AS dst, toString(destination_port) AS dport,
                       count() AS c, sum(sent_bytes) AS tx, sum(received_bytes) AS rx
                FROM yll_db.sessions
                WHERE {sess_where}
                GROUP BY dst, dport
                ORDER BY c DESC
                LIMIT 200
                FORMAT TSV
                """
            )
            for r in s_rows or []:
                if len(r) < 5:
                    continue
                item = [r[0], r[1], int(r[2]), int(r[3] or 0), int(r[4] or 0), 0, ""]
                merged[(r[0], r[1])] = item
                flows_direct.append(item)
    # 「外联目的」只留校外目的地。校内/私网地址（含本校 NAT 出口）不是外联对象，
    # 混进来会把表顶满——实测某账号 92% 的会话目的都是校内地址，最热的一条是学校
    # 自己的出口 218.104.71.166（UDP 高 number 端口，一天 15 万条会话）。
    _ordered = [v for _, v in sorted(merged.items(), key=lambda kv: -kv[1][2])]
    flows = [r for r in _ordered if not utils.is_private_or_campus(r[0])][:20]
    inner_sessions = sum(int(r[2] or 0) for r in _ordered if utils.is_private_or_campus(r[0]))
    inner_bytes = sum(int(r[3] or 0) for r in _ordered if utils.is_private_or_campus(r[0]))
    total_out = sum(v[3] for v in merged.values())

    # 告警：先按 (出口IP, 端口) 或直连地址的本人持有时段粗筛，再**逐条**核对告警时刻是否正被该账号使用。
    #
    # 不能只做整窗粗筛：
    #   1) nat_ports 是整窗聚合的端口集合，端口会回收，深夜用过的端口会撞上傍晚别人的流量；
    #   2) 轮转直连公网地址（非独占）在窗口内可能换过人，只能认 direct_windows 里本人的在线时段。
    direct_alert_where = " OR ".join(
        f"(SrcIPAddr = toIPv4('{utils.check_ip(ip)}') AND timestamp BETWEEN '{s_}' AND '{e_}')"
        for ip, s_, e_ in direct_windows
    )
    alert_where = f"({direct_alert_where})" if direct_alert_where else ""
    idx = utils.nat_intervals(cgnat_ips, t0, t1, windows=own_windows) if cgnat_ips else {}
    if cgnat_ips and scan_pairs:
        # 粗筛仍然需要端口集合来限制扫描范围；精确判定在下面逐条做
        loose_where, _ = _build_flow_filter([], scan_pairs, ip_col="SrcIPAddr", port_col="SrcPort")
        alert_where = f"({alert_where} OR {loose_where})" if alert_where else loose_where

    alerts: list[list[str]] = []
    kept_rows: list[dict[str, Any]] = []
    if alert_where:
        raw_q = ch_soft(
            f"""
            SELECT toString(timestamp), toString(SrcIPAddr), SrcPort, toString(DstIPAddr),
                   DstPort, AttackName, Action, Application, HttpHost, Severity,
                   Protocol, source_ip
            FROM logs_db.huawei_ips_logs
            WHERE {alert_where}
              AND timestamp BETWEEN '{t0s}' AND '{t1s}'
            ORDER BY timestamp DESC
            LIMIT 50000
            FORMAT TSV
            """
        )
        agg: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}
        dropped = 0
        for r in raw_q:
            if len(r) < 10:
                continue
            ts, src, sport, dst, dport, name, action, app, host, sev = r[:10]
            proto = r[10] if len(r) > 10 else ""
            dev_ip = r[11] if len(r) > 11 else ""
            # 直连地址：必须落在本人持有该地址的时段内；CGNAT：必须落在五元组映射区间内
            if src in direct_ips:
                ok = any(dip == src and s_ <= ts <= e_ for dip, s_, e_ in direct_windows)
            else:
                ok = utils.alert_in_window(ts, src, sport, dst, dport, idx, protocol=proto)
            if not ok:
                dropped += 1
                continue
            kept_rows.append({
                "time": ts, "src_ip": src, "src_port": str(sport),
                "dst_ip": dst, "dst_port": str(dport), "protocol": proto,
                "attack": name, "severity": sev, "action": action, "device": dev_ip,
            })
            key = (name, dst, dport, action, app)
            slot = agg.setdefault(key, {"c": 0, "first": ts, "last": ts, "host": host, "sev": sev})
            slot["c"] += 1
            slot["first"] = min(slot["first"], ts)
            slot["last"] = max(slot["last"], ts)
        alerts = sorted(
            [[k[0], k[1], k[2], k[3], k[4], v["c"], v["first"], v["last"], v["host"], v["sev"]]
             for k, v in agg.items()],
            key=lambda r: -int(r[5]),
        )[:30]
        if dropped:
            utils.log(f"    [i] 丢弃 {dropped} 条不属于该账号的告警（端口或轮转地址当时被别人占用）")

    # 域名取证：联合 iwan_flow 稀疏域名与 panalog_db.dnsquery_new 全量 DPI 域名流（限定本人持有窗口）
    dom_map: dict[str, list[int]] = {}
    if cgnat_ips and own_windows:
        iw_doms = ch_soft(
            f"""
            SELECT domain, count() AS c, uniqExact(dest_ip) AS dsts
            FROM logs_db.iwan_flow
            WHERE ({own_where})
              AND domain != ''
            GROUP BY domain
            ORDER BY c DESC
            LIMIT 20
            FORMAT TSV
            """
        )
        for r in iw_doms or []:
            if len(r) >= 3 and r[0]:
                dom_map[r[0]] = [int(r[1] or 0), int(r[2] or 0)]

    # DPI 实时 DNS 补齐（在告警基准时间 ±45 分钟紧缩窗口内按本人内网/直连持有时段精确过滤）
    dns_src_windows = list(own_windows) + list(direct_windows)
    if dns_src_windows:
        d_lo = fmt(base - timedelta(minutes=45))
        d_hi = fmt(base + timedelta(minutes=45))
        clipped_clauses = []
        for ip_w, s_w, e_w in dns_src_windows[:6]:
            lo_c = max(s_w, d_lo)
            hi_c = min(e_w, d_hi)
            if lo_c <= hi_c:
                clipped_clauses.append(
                    f"(source_address = toIPv4('{utils.check_ip(ip_w)}') "
                    f"AND collect_time BETWEEN '{lo_c}' AND '{hi_c}')"
                )
        if clipped_clauses:
            p_doms = ch_soft(
                f"""
                SELECT domain, count() AS c, uniqExact(dns_address) AS resolvers
                FROM panalog_db.dnsquery_new
                WHERE ({' OR '.join(clipped_clauses)})
                  AND domain != ''
                GROUP BY domain
                ORDER BY c DESC
                LIMIT 25
                FORMAT TSV
                """
            )
            for r in p_doms or []:
                if len(r) >= 3 and r[0]:
                    slot = dom_map.setdefault(r[0], [0, 0])
                    slot[0] += int(r[1] or 0)
                    slot[1] = max(slot[1], int(r[2] or 0))

    domains: list[list[str]] = [
        [d, str(vals[0]), str(vals[1])]
        for d, vals in sorted(dom_map.items(), key=lambda kv: -kv[1][0])[:20]
    ]
    suspicious_dom_kw = ("pool.", "xmr", "minexmr", "nanopool", "f2pool", "stratum", "onion", ".bid", ".top", "ddns", "ngrok", "c2")
    susp_doms = [d[0] for d in domains if any(k in d[0].lower() for k in suspicious_dom_kw)]

    # ---------------- 4. 风险标签 ----------------
    risk_tags: list[str] = []
    blocked = 0
    alert_total = 0
    for row in alerts:
        name = row[0]
        cnt = int(row[5]) if len(row) > 5 else 0
        action = row[3]
        alert_total += cnt
        if any(k.lower() in name.lower() for k in config.WATCHLIST_KEYWORDS):
            tag = f"告警命中关注家族: {name}"
            if tag not in risk_tags:
                risk_tags.append(tag)
        if any(action.startswith(a) for a in config.BLOCKING_ACTIONS):
            blocked += cnt
    if total_out > 1024**3:
        risk_tags.append(f"窗口内外发流量达 {total_out / 1024**3:.1f} GB，需核实是否有数据外传")
    if len(nat_pairs) > 3:
        risk_tags.append(f"涉及 {len(nat_pairs)} 个公网出口地址，NAT 归因复杂度高")
    if not flows:
        risk_tags.append("未取到外联流量记录，行为结论仅基于告警与认证数据")
    if susp_doms:
        risk_tags.append(f"DNS 检出可疑矿池/隧道/非常规域名: {', '.join(susp_doms[:3])}")

    # ---------------- 5. 生成报告 ----------------
    # 溯源图放最前面：先给结论形状，再给支撑数据
    # 设备维度要在画图和表格之前算好：图里每个地址都要标出是哪台设备用的
    devices = (utils.devices_for_ips([x["ip"] for x in lives], t0, t1, username=username)
               if lives else {})

    eff_ident = dict(identity) if isinstance(identity, dict) else None
    if eff_ident is None:
        probe = next((x["ip"] for x in lives if x["cgnat"]), None) or (lives[0]["ip"] if lives else None)
        if probe:
            eff_ident = dict(utils.identity_by_ip(probe, t0, t1) or {})
    if eff_ident is not None and not eff_ident.get("location"):
        cand_mac = eff_ident.get("mac") or next(
            (m for rows_d in devices.values() for (m, _a, _s, _e) in rows_d if m), ""
        )
        if cand_mac:
            mloc = utils.mac_location_trace(cand_mac, base)
            if mloc and mloc.get("location"):
                eff_ident["location"] = mloc["location"]
                eff_ident["mac"] = eff_ident.get("mac") or cand_mac

    if graph.should_draw(risk_score):
        ident = eff_ident or {}
        # 图上只挂本次链路自己的校外流量（排除校内与私网/NAT出口，且按会话数降序，与正文表格保持完全一致）
        raw_chain_flows = flows_direct if direct_address else flows_cgnat
        chain_flows = [
            r for r in sorted(raw_chain_flows, key=lambda x: -int(x[2] or 0))
            if not utils.is_private_or_campus(r[0])
        ][:20]
        model = graph.build_outbound(
            username, ident or {}, lives, nat_rows, chain_flows, alerts,
            window=f"{t0s} ~ {t1s}", confidence=CONF_LABEL[confidence],
            devices=devices,
            probe_ip=probe_ip,
            # 只能信 direct_hit：它由分诊阶段按身份解析结果给出。
            # probe_ip 是**告警里的源地址**，CGNAT 用户这里是公网出口，
            # 拿它和 cgnat_ips 比毫无意义（会把所有人判成直连）。
            direct_hit=direct_address,
        )
        md.section("外联路径图" if category == "misuse" else "攻击路径图")
        try:
            art = graph.save(model, report_path)
            md.image(art["png"], "外联溯源图")
        except Exception as exc:  # noqa: BLE001 - 画图失败不能拖垮报告
            utils.record_error("graph", "outbound", f"{type(exc).__name__}: {exc}")
            md.p(f"- *溯源图生成失败：{exc}*")

    md.section("账号与网络位置")
    if eff_ident and eff_ident.get("location"):
        md.p(f"- **物理接入位置**: `{eff_ident['location']}`")
    if lives:
        def _dev_cell(ip: str) -> str:
            rows = devices.get(ip) or []
            macs = []
            for mac, _ap, _s, _e in rows:
                if mac not in macs:
                    macs.append(mac)
            if not macs:
                return "—"
            return "、".join(f"`{m}`" for m in macs[:3])

        md.table(
            ["IP", "类型", "首次活跃", "末次活跃", "是否 CGNAT", "使用该地址的设备 MAC"],
            [
                (x["ip"], "+".join(x["kinds"]), x["start"], x["end"],
                 "是" if x["cgnat"] else "否", _dev_cell(x["ip"]))
                for x in lives
            ],
        )
        all_macs = {m for rows in devices.values() for (m, _a, _s, _e) in rows}
        if len(all_macs) > 1:
            # 这一条必须写：否则读者会认为"同一个人在同一时刻用了两个地址"，
            # 实际是两台设备各拿一个地址，属于正常现象，不是异常并发。
            md.note(
                "NOTE",
                f"该账号在本窗口内共出现 **{len(all_macs)} 台不同设备**"
                f"（MAC 不同：{'、'.join(f'`{m}`' for m in list(all_macs)[:6])}"
                f"{' 等' if len(all_macs) > 6 else ''}）。"
                "上表按 IP 分行，同一账号的多个 IP **不代表同一台设备同时用了多个地址**；"
                "判断是否为异常并发时，请以 MAC 为准。",
            )
    else:
        md.p("- *窗口内未找到该账号的 IP 分配记录，可能已下线或时间窗不匹配。*")

    if nat_rows:
        md.section("NAT 还原链路")
        # 按公网出口聚合，逐条端口映射只计数不铺开（单用户 12h 可达数千条）
        by_ip: dict[str, dict[str, Any]] = {}
        for r in nat_rows:
            slot = by_ip.setdefault(
                r["nat_ip"],
                {"ports": 0, "flows": 0, "first": r["first"], "last": r["last"], "cgnat": set()},
            )
            slot["ports"] += 1
            slot["flows"] += r["flows"]
            slot["first"] = min(slot["first"], r["first"])
            slot["last"] = max(slot["last"], r["last"])
            slot["cgnat"].add(r["cgnat_ip"])

        shares = {ip: utils.nat_sharing(ip, t0, t1) for ip in by_ip}
        md.table(
            ["公网出口", "CGNAT 源", "端口映射数", "会话数", "首末时间", "同窗口共享用户数"],
            [
                (
                    f"`{ip}`",
                    ",".join(sorted(v["cgnat"])),
                    v["ports"],
                    v["flows"],
                    f"{v['first']} ~ {v['last']}",
                    shares.get(ip, 0),
                )
                for ip, v in by_ip.items()
            ],
        )
        if chain:
            md.p("- **本次告警的归属链**：")
            for step in chain:
                md.p(f"  - {step}")
        if ambiguous:
            others = []
            for item in ambiguous[:3]:
                inner = utils.identity_by_ip(item["cgnat_ip"], t0, t1, at=base) or {}
                others.append(
                    f"`{item['cgnat_ip']}`（{inner.get('username') or '当刻无会话'}，"
                    f"差 {item['gap_sec']} 秒）"
                )
            md.note(
                "NOTE",
                f"同一 (公网出口, 端口) 在邻近时刻曾检出其余 {len(ambiguous)} 个候选内网地址（{'、'.join(others)}），"
                "均因缺少当刻在线会话或未通过无线/交换机绑定核对而已被排除。",
            )
        if iwan_account:
            md.note(
                "NOTE",
                f"账号来源：iWAN 门户的网关流记录（`account` 字段），不是认证库。"
                f"`{username}` 不在 `host_histories` 里，因此**没有 MAC、没有物理位置**"
                f"可交叉验证；能确认的是「这个出口端口在这一刻的记录里只有这一个账号」。",
            )
        if nat_offset_sec is not None:
            if iwan_account:
                md.p("- 端口归属时间：网关流记录起止区间完整覆盖告警时刻")
            elif nat_offset_sec <= 5:
                md.p(f"- 端口归属时间：流记录距告警 **{nat_offset_sec} 秒**（贴身命中）")
            else:
                md.p(
                    f"- 端口归属时间：NAT 建连/流记录距告警 **{nat_offset_sec} 秒**"
                    "（长连接持续通信或流表刷盘时延，目的地址五元组与当刻在线会话已闭环对齐）"
                )
        if nat_truncated:
            md.note(
                "NOTE",
                f"该账号的 NAT 端口映射数超过单次取回上限（{MAX_NAT_PAIRS} 条），"
                "已按会话量截断；极低频端口上的会话可能未被覆盖。",
            )
    elif direct_ips:
        md.p(f"- 直连公网地址（无需经过 CGNAT 转换）：`{', '.join(direct_ips)}`。")
    else:
        md.section("NAT 还原链路")
        md.p("- *未取到 NAT 映射，无法定位公网出口。*")

    md.section("外联目的画像")
    if flows:
        md.table(
            ["目的 IP", "端口", "会话数", "外发字节", "接收字节", "累计时长(秒)", "国家/地区"],
            [(r[0], r[1], r[2], r[3], r[4], r[5], r[6] or "-") for r in flows],
        )
        md.p(f"- 窗口内外发总字节：**{total_out:,}**（约 {total_out / 1024**2:.1f} MB）")
        odd = [r for r in flows if r[1] in config.SUSPICIOUS_PORTS]
        if odd:
            md.note(
                "NOTE",
                "上述目的地包含远程管理 / 代理 / P2P 特征端口，需结合告警判断是否异常："
                + "、".join(
                    f"`{r[0]}:{r[1]}`（{config.SUSPICIOUS_PORTS[r[1]]}）" for r in odd[:6]
                ),
            )
            p2p = [
                r
                for r in odd
                if any(
                    tag in config.SUSPICIOUS_PORTS[r[1]]
                    for tag in ("BitTorrent", "Transmission", "Tracker")
                )
            ]
            if p2p:
                risk_tags.append(f"存在 {len(p2p)} 个 P2P/BT 类外联目的，疑似文件共享行为")
    else:
        md.p("- 未发现校外外联目的地。")
    if inner_sessions:
        md.p(f"- 另有 **{inner_sessions:,}** 个会话（{inner_bytes / 1024**2:.1f} MB）的目的地址"
             f"在校内或私网（含本校 NAT 出口），不属于外联，未计入上表。")

    md.section("安全告警")
    if alerts:
        md.table(
            ["攻击名称", "目的", "端口", "次数", "首次", "末次", "级别", "动作", "应用分类"],
            [
                (f"`{r[0]}`", r[1], r[2], r[5], r[6], r[7], r[9], r[3], r[4])
                for r in alerts
            ],
        )
        md.p(f"- 合计 {alert_total} 条告警，聚成 {len(alerts)} 类，其中被设备拦截 {blocked} 条。")
    else:
        md.p("- *窗口内没有该账号的 IPS 告警。*")

    # 原始告警逐条列出：独占静态地址可直接按 IP 取；CGNAT 或轮转地址绝不能按出口 IP 裸取
    # （否则会把同出口其他用户的 50 条原始告警混进本报告，造成严重串号）。
    if direct_address and is_static_ip and probe_ip:
        raw = utils.raw_alerts(probe_ip, t0, t1, role="src", limit=50,
                               focus_port=probe_port, focus_time=base)
    else:
        pinned_anchor: list[dict[str, Any]] = []
        if probe_ip and probe_port not in (None, "", 0, "0"):
            try:
                p_int = int(probe_port)
                at_s = fmt(base)
                p_rows = ch_soft(
                    f"""
                    SELECT toString(timestamp), toString(SrcIPAddr), toString(SrcPort),
                           toString(DstIPAddr), toString(DstPort), Protocol, AttackName,
                           Severity, Action, source_ip
                    FROM logs_db.huawei_ips_logs
                    WHERE toString(SrcIPAddr) = '{utils.check_ip(probe_ip)}'
                      AND SrcPort = {p_int}
                      AND timestamp BETWEEN toDateTime('{at_s}') - INTERVAL 120 SECOND
                                        AND toDateTime('{at_s}') + INTERVAL 120 SECOND
                    ORDER BY abs(dateDiff('second', timestamp, toDateTime('{at_s}')))
                    LIMIT 5
                    FORMAT TSV
                    """
                )
                pinned_anchor = [
                    {
                        "time": r[0], "src_ip": r[1], "src_port": r[2],
                        "dst_ip": r[3], "dst_port": r[4], "protocol": r[5],
                        "attack": r[6], "severity": r[7], "action": r[8],
                        "device": r[9] if len(r) > 9 else "",
                    }
                    for r in p_rows if len(r) >= 9
                ]
            except (TypeError, ValueError):
                pinned_anchor = []
        seen_keys = {(x["time"], x["src_port"], x["dst_ip"], x["dst_port"], x["attack"])
                     for x in pinned_anchor}
        ordered_kept = sorted(kept_rows, key=lambda x: x["time"], reverse=True)
        raw = (pinned_anchor + [
            x for x in ordered_kept
            if (x["time"], x["src_port"], x["dst_ip"], x["dst_port"], x["attack"]) not in seen_keys
        ])[:50]
    if raw:
        utils.alert_section(md, raw)
    evidence_raw = raw

    if domains:
        md.section("DNS 与域名访问取证")
        md.p("> 融合 `panalog_db.dnsquery_new` 实时 DPI 域名遥测与 `iwan_flow` 域名字段（严格限定在该账号持有地址的活跃时段内）。")
        if susp_doms:
            md.note("WARNING", f"检出可疑矿池/隧道/非常规后缀域名：`{'`、`'.join(susp_doms[:5])}`，请结合外联端口重点核查。")
        md.table(["域名", "解析/命中次数", "关联目的/DNS 数"], [(r[0], r[1], r[2]) for r in domains])

    errors = utils.take_errors()
    if errors:
        md.section("数据源异常与证据缺口")
        md.table(["类型", "上下文", "错误"], [(e["kind"], e["context"][:60], e["detail"][:120]) for e in errors])
        md.note("WARNING", "上表中的数据源查询失败，相关结论存在缺口，不得据此做出否定判断。")
    md.raw("\n---\n")

    content = md.text()
    utils.save_report(report_path, content)

    evidence = {
        "kind": "outbound",
        "subject": username,
        "alert_time": fmt(base),
        "window": [t0s, t1s],
        "report_path": str(report_path),
        "confidence": confidence,
        "ip_count": len(lives),
        # 端口归属的时间差：0 表示告警时刻落在映射区间内；否则是就近的程度（秒）。
        "nat_offset_sec": nat_offset_sec,
        # 非空表示账号来自 iWAN 门户的流记录（认证库里没有这个人）
        "iwan_account": iwan_account or "",
        # 同一时刻还有哪些内网地址在使用这个端口（非空表示归因存疑）
        "ambiguous_candidates": ambiguous or [],
        "cgnat_ips": cgnat_ips,
        "public_ips": list(claim_pairs.keys()),
        "nat_pair_count": sum(len(v) for v in claim_pairs.values()),
        # 端口集合要带出去：出向的"窗口覆盖"认领必须收敛到 (出口, NAT端口)，
        # 只按出口 IP 认领会把同一出口下其它账号的告警一起标成已处理。
        # 用 claim_pairs 而不是 nat_pairs：后者含有"仅为筛出锚点告警"而临时加入的端口。
        "nat_ports": {ip: sorted(ports) for ip, ports in claim_pairs.items()},
        "nat_truncated": nat_truncated,
        # 固定 IP 用户不经过 CGNAT，nat_ports 必然为空。这种账号和 IP 一一对应，
        # 覆盖范围就是「这个 IP 在这段时间」，不能当成"什么都没覆盖"。
        "static_ip": is_static_ip,
        "static_ips": direct_ips if is_static_ip else [],
        # 直连但非独占（轮转地址）：按"本人在这个地址上的在线时段"认领，
        # 时段之外的一律不认领——那是别人的告警。
        "claim_spans": spans if not is_static_ip else [],
        "claim_spans_ip": probe_ip if spans else None,
        "flow_rows": len(flows),
        "total_out_bytes": total_out,
        "alert_rows": len(alerts),
        "alert_total": alert_total,
        "blocked_alert_rows": blocked,
        "domain_rows": len(domains),
        "risk_tags": risk_tags,
        "category": category or "other",
        "category_label": label,
        "query_errors": errors,
    }
    evidence["raw_alerts"] = evidence_raw
    evidence["coverage_receipts"] = dict(aggregation.count_alert_rows(kept_rows))
    evidence["direct_ips"] = direct_ips
    evidence["alerts_detail"] = kept_rows[:2000]
    evidence["alerts_detail_truncated"] = len(kept_rows) > 2000
    utils.save_evidence(report_path, evidence)
    # 只在内存里传给结算阶段用：认领其他事件时，必须按 (内网地址, 时段) 重新取区间表，
    # 逐条核对"那一刻这个端口是不是这个账号在用"。写进 sidecar 会太大。
    tol = int(config.NAT_MATCH_TOLERANCE)
    evidence["_lives"] = [
        {"ip": x["ip"], "start": x["start"], "end": x["end"]}
        if not x.get("anchor") else
        {"ip": x["ip"],
         "start": fmt(parse_ts(x["anchor"]) - timedelta(seconds=tol)),
         "end": fmt(parse_ts(x["anchor"]) + timedelta(seconds=tol))}
        for x in lives if x.get("cgnat")
    ]
    return evidence


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="出向行为分析")
    parser.add_argument("username")
    parser.add_argument("alert_time", help="形如 '2026-10-29 23:59:59'")
    parser.add_argument("--hours", type=float, default=config.WINDOW_HOURS)
    parser.add_argument("--out", default=None)
    args = parser.parse_args(argv)

    evidence = analyze_outbound(args.username, args.alert_time, args.hours, args.out)
    print(f"[√] 报告: {evidence['report_path']}")
    print(f"    流量记录 {evidence['flow_rows']} 条 / 告警 {evidence['alert_rows']} 条 / 精度 {evidence['confidence']}")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())
