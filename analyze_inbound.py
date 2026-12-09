"""入向攻击分析：以被攻击资产为靶心，刻画攻击面并回传关联告警指纹。

与出向的区别：入向不需要 NAT 补链，重点是「资产归属」——把受害 IP 落到
账号 / MAC / 接入位置，再刻画谁在打它、攻击者还打了谁。
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import alert_aggregation as aggregation
import config
import graph
import utils
from utils import Md, ch_soft, fmt, parse_ts

# 逐跳反查每一步的结论，写报告时直接取用，避免各处措辞不一致
_HOP_VERDICT = {
    "access": "✅ 终端接入口",
    "aggregate": "⚠ 聚合口（不是终端口）",
    "down": "↓ 继续下跳",
    "stale": "⛔ 下游表里没有这条",
    "vlan_mismatch": "⛔ 对端不承载该 VLAN",
    "open": "⛔ 对端不明",
    "unknown": "⚠ 查询失败",
    "loop": "⛔ 环路",
}


def _reverse_shared(victim_ip: str, dst_ports: list[int], attacker_ip: str,
                    attacker_port: Any, base: Any, t0: Any, t1: Any) -> list[dict[str, Any]]:
    """共用出口反查：出口 + 目的端口 + 时刻 → 内网地址 → 账号 → 设备。

    共用出口本身指不到人，但 NAT 日志里有"那一个端口当时映射给谁"的记录。
    这里逐端口反查，再把内网地址落到账号。判定规则和认领一致：
      · 时间差在 NAT_MATCH_TOLERANCE 内且候选唯一 → 可采信；
      · 同端口有多个人同时满足 → 一律不采信，只列出来（宁可未归属）。
    """
    out: list[dict[str, Any]] = []
    for port in dst_ports:
        # 先按完整五元组找（出口IP, 出口端口, 攻击者IP, 攻击者端口），
        # 找不到再退一步只按目的地址——退化时必须标明，因为同端口上可能十几个人。
        has_port = attacker_port not in (None, "", 0, "0")
        tight = has_port
        try:
            cands = utils.nat_atoms(victim_ip, port, base, dest_ip=attacker_ip,
                                    dest_port=attacker_port if has_port else None,
                                    window_sec=config.NAT_MATCH_MAX_GAP, limit=6)
            if tight and not cands:
                tight = False
                cands = utils.nat_atoms(victim_ip, port, base, dest_ip=attacker_ip,
                                        window_sec=config.NAT_MATCH_MAX_GAP, limit=6)
        except Exception as exc:  # noqa: BLE001 - 反查失败不能拖垮报告
            utils.record_error("nat_reverse", "inbound", f"{type(exc).__name__}: {exc}")
            continue
        near = [c for c in cands if int(c.get("gap_sec") or 0) <= config.NAT_MATCH_TOLERANCE]
        if not cands:
            out.append({"port": port, "inner": "", "user": "", "where": "", "gap": None,
                        "verdict": "NAT 日志里没有该端口的映射记录"})
            continue
        if len(near) > 1:
            names = "、".join(f"{c['cgnat_ip']}（差 {c['gap_sec']} 秒）" for c in near)
            out.append({"port": port, "inner": "", "user": "", "where": "", "gap": None,
                        "verdict": f"不唯一，不采信：{names} 同时在容差内"})
            continue
        pick = near[0] if near else cands[0]
        gap = int(pick.get("gap_sec") or 0)
        ident = utils.resolve_identity(pick["cgnat_ip"], None, t0, t1,
                                       at=base, dest_ip=attacker_ip)
        who = ident.get("identity") or {}
        if not near:
            trust = "超出容差，仅作线索"
        elif tight:
            trust = "五元组唯一，可采信"
        else:
            trust = "缺攻击者源端口，仅按目的地址匹配（弱证据）"
        if ident.get("outcome") not in (None, "attributed") or ident.get("ambiguous_candidates"):
            trust = "内网地址已查到，但那一刻账号不唯一，不采信"
        out.append({
            "port": port,
            "inner": pick["cgnat_ip"],
            "user": who.get("username") or "",
            "where": who.get("location") or who.get("ap") or (
                f"{who.get('switch')} {who.get('port')}" if who.get("switch") else ""),
            "mac": who.get("mac") or "",
            "gap": gap,
            "verdict": trust,
        })
    return out


def _vlan_text(device: dict[str, Any]) -> str:
    """VLAN 有两个来源，冲突时必须都说出来，并附带 vlan_info 中的楼宇/业务名称。"""
    mac_vlan = str(device.get("vlan") or "").strip()
    vname = str(device.get("vlan_name") or "").strip()
    acc = device.get("access") or {}
    acc_vlan = str(acc.get("vlan") or "").strip()
    if mac_vlan and acc_vlan and mac_vlan != acc_vlan:
        left = utils.format_vlan(mac_vlan, vname)
        return f"{left}（MAC 表）/ {acc_vlan}（接入端口）——两者不一致，需现场核实"
    chosen = mac_vlan or acc_vlan
    return utils.format_vlan(chosen, vname) if chosen else "未查到"


def _fmt_ports(count: Any, sample: str) -> str:
    """把 uniqExact/groupUniqArray 的原始结果渲染成人类可读的端口描述。"""
    ports = [p.strip() for p in str(sample).strip("[]").split(",") if p.strip()]
    try:
        n = int(count)
    except (TypeError, ValueError):
        n = len(ports)
    if n <= 1:
        return ports[0] if ports else "多个"
    return f"{n} 个（如 {'、'.join(ports)}）"


def _victim_profile(victim_ip: str, t0s: str, t1s: str) -> list[list[str]]:
    """谁在打这个资产：按攻击源 + 手法聚合。

    不按源端口分组——同一个攻击者打同一手法时源端口往往成百上千个，
    逐端口铺开只会把报告淹没；这里改成统计「涉及多少个目标端口」。
    """
    return ch_soft(
        f"""
        SELECT AttackName, toString(SrcIPAddr) AS src,
               uniqExact(DstPort) AS ports, groupUniqArray(3)(DstPort) AS sample_ports,
               count() AS c, min(timestamp) AS first_seen, max(timestamp) AS last_seen,
               any(Severity) AS sev, any(Action) AS act
        FROM logs_db.huawei_ips_logs
        WHERE DstIPAddr = toIPv4('{utils.check_ip(victim_ip)}')
          AND timestamp BETWEEN '{t0s}' AND '{t1s}'
        GROUP BY AttackName, src
        ORDER BY c DESC
        LIMIT 30
        FORMAT TSV
        """
    )


def _reverse_one(victim_ip: str, port: int, src: str, sport: int,
                 ts: str) -> dict | None:
    """把一条入向告警落到内网地址。只认容差内且唯一的落点，否则返回 None。

    两级匹配：先按「出口端口 + 攻击者地址 + 攻击者源端口」找完整五元组，
    找不到再退一步只按攻击者地址。任何一级出现"容差内不止一个人"，直接放弃——
    共用出口上的端口会被反复复用，取最近的那个等于按时间猜人。
    """
    for dest_port in (sport or None, None):
        try:
            cands = utils.nat_atoms(victim_ip, port or None, ts, dest_ip=src,
                                    dest_port=dest_port,
                                    window_sec=config.NAT_MATCH_MAX_GAP, limit=4)
        except Exception as exc:  # noqa: BLE001 - 反查失败只是这一条没结论
            utils.record_error("shared_profile", "inbound", f"{type(exc).__name__}: {exc}")
            return None
        near = [c for c in cands
                if int(c.get("gap_sec") or 0) <= config.NAT_MATCH_TOLERANCE]
        if len(near) == 1:
            return near[0]
        if len(near) > 1:
            return None
    return None


def _shared_profile(victim_ip: str, t0s: str, t1s: str,
                    max_alerts: int = 2000) -> tuple[list[dict[str, Any]], int]:
    """共用出口的受击画像：先落到「谁被打」，再画「挨了多少打」。

    公网地址只是一个出口，背后是很多人，所以不能拿它当靶标。每条告警都要先回答
    「它打在谁身上」：
      1) 目的端口 + 时刻 → NAT 日志 → 那一刻的内网地址；
      2) 内网地址 + 时刻 → 认证库 → MAC / 账号（会话要包住那一刻）；
      3) 以 MAC 判「同一台机器」，MAC 缺失退到账号，再缺退到地址。

    地址变了 MAC 没变 → 同一台（无线换有线）；地址没变 MAC 变了 → 两台（当天换了人）。

    逐条反查太贵，按「端口 + 分钟」缓存：同一分钟内同一端口的映射不会换人，
    实测一份报告只需 4~34 次查询。

    Returns: (victims, unparsed)
      victims: [{ip, mac, user, total, first, rows:[…]}]，rows 是「手法 × 攻击源」明细
      unparsed: 反查不到内网地址的告警条数（不计入任何受害者）
    """
    alerts = ch_soft(
        f"""
        SELECT toString(timestamp) AS ts, toString(SrcIPAddr) AS src, SrcPort, DstPort,
               AttackName, Severity, Action
        FROM logs_db.huawei_ips_logs
        WHERE DstIPAddr = toIPv4('{utils.check_ip(victim_ip)}')
          AND timestamp BETWEEN '{t0s}' AND '{t1s}'
        ORDER BY timestamp
        LIMIT {max_alerts}
        FORMAT TSV
        """
    )

    nat_cache: dict[tuple, dict | None] = {}
    who_cache: dict[tuple, tuple[str, str, str]] = {}
    victims: dict[str, dict[str, Any]] = {}
    unparsed = 0

    for r in alerts:
        if len(r) < 7:
            continue
        ts, src, sport, port, name, sev, act = r[0], r[1], r[2], r[3], r[4], r[5], r[6]
        try:
            port_i = int(port)
        except (TypeError, ValueError):
            port_i = 0
        try:
            sport_i = int(sport)
        except (TypeError, ValueError):
            sport_i = 0

        bucket = (port_i, sport_i, str(ts)[:16])          # 端口 + 源端口 + 分钟
        if bucket not in nat_cache:
            # 先按完整五元组找（出口端口 + 攻击者地址 + 攻击者源端口），找不到再退一步
            # 只按攻击者地址——退化时必须要求唯一，否则同端口上十几个人分不出来。
            nat_cache[bucket] = _reverse_one(victim_ip, port_i, src, sport_i, ts)

        pick = nat_cache[bucket]
        if not pick:
            unparsed += 1
            continue

        inner = pick["cgnat_ip"]
        wkey = (inner, str(ts)[:16])
        if wkey not in who_cache:
            try:
                ident = utils.resolve_identity(inner, None, t0s, t1s, at=ts)
                who = ident.get("identity") or {}
                who_cache[wkey] = (inner, who.get("mac") or "", who.get("username") or "")
            except Exception as exc:  # noqa: BLE001
                utils.record_error("shared_profile", "inbound", f"{type(exc).__name__}: {exc}")
                who_cache[wkey] = (inner, "", "")

        inner, mac, user = who_cache[wkey]
        key = f"mac:{mac}" if mac else (f"user:{user}" if user else f"ip:{inner}")
        v = victims.setdefault(key, {"ip": inner, "mac": mac, "user": user,
                                     "total": 0, "first": ts, "rows": {}})
        if not v["mac"] and mac:
            v["mac"] = mac
        if not v["user"] and user:
            v["user"] = user
        v["total"] += 1
        v["first"] = min(v["first"], ts)

        rk = (name, src)
        row = v["rows"].setdefault(rk, {"name": name, "src": src, "ports": [], "c": 0,
                                        "first": ts, "last": ts, "sev": sev, "act": act})
        row["c"] += 1
        if port_i and port_i not in row["ports"]:
            row["ports"].append(port_i)
        row["first"] = min(row["first"], ts)
        row["last"] = max(row["last"], ts)

    out = []
    for k, v in victims.items():
        rows = sorted(v["rows"].values(), key=lambda x: (-x["c"], x["first"]))
        out.append({"key": k, "ip": v["ip"], "mac": v["mac"], "user": v["user"],
                    "total": v["total"], "first": v["first"], "rows": rows})
    out.sort(key=lambda x: x["first"])
    return out, unparsed


def _attacker_spread(attacker_ip: str, t0s: str, t1s: str, exclude_ip: str | None = None) -> list[list[str]]:
    """这个攻击者还打了谁：横向扩散轨迹（默认排除本次受害资产，避免与受击画像重复）。"""
    exclude = f" AND DstIPAddr != toIPv4('{utils.check_ip(exclude_ip)}')" if exclude_ip else ""
    return ch_soft(
        f"""
        SELECT toString(DstIPAddr) AS dst, DstPort, AttackName,
               count() AS c, min(timestamp) AS first_seen, max(timestamp) AS last_seen
        FROM logs_db.huawei_ips_logs
        WHERE SrcIPAddr = toIPv4('{utils.check_ip(attacker_ip)}')
          AND timestamp BETWEEN '{t0s}' AND '{t1s}'
          {exclude}
        GROUP BY dst, DstPort, AttackName
        ORDER BY c DESC
        LIMIT 1000
        FORMAT TSV
        """
    )


def _spread_plan(spread: list[list[str]]) -> tuple[list[str], list[str], dict[str, str]]:
    """决定横向扩散哪些目标合并进本报告、哪些必须单独分析。

    合并的前提是"这个目标只是被同一次扫描顺带打到"。如果目标自己命中了挖矿、
    隧道、后门这类手法，它多半自己就是问题主机，合并掉等于没人看它，所以单列。
    返回 (可合并的目标, 需单列的目标, {目标: 命中原因})。
    """
    hit_at: dict[str, str] = {}
    for row in spread:
        if len(row) < 3:
            continue
        dst, name = row[0], row[2]
        low = name.lower()
        for kw in config.SPREAD_ESCALATE_KEYWORDS:
            if kw.lower() in low:
                hit_at.setdefault(dst, f"{kw}（{name}）")
                break
    all_targets: list[str] = []
    for row in spread:
        if row and row[0] not in all_targets:
            all_targets.append(row[0])
    merged = [t for t in all_targets if t not in hit_at]
    escalated = [t for t in all_targets if t in hit_at]
    return merged, escalated, hit_at


def _ban_record(attacker_ip: str) -> list[tuple]:
    """攻击者是否已在封禁库中（MariaDB attack_records）。"""

    def _q(cur):
        cur.execute(
            """
            SELECT service_name, service_port, attack_count, ban_start_time, ban_end_time
            FROM attack_records WHERE attack_ip = %s
            ORDER BY start_time DESC LIMIT 3
            """,
            (attacker_ip,),
        )
        return list(cur.fetchall())

    return utils.maria_soft(_q, default=[]) or []


def _bounds(rows: list[list[str]]) -> tuple[str, str] | None:
    """从 profile/spread 行里取首末时间（第 5、6 列）。没有时间就返回 None。"""
    firsts = [r[5] for r in rows if len(r) > 6 and r[5]]
    lasts = [r[6] for r in rows if len(r) > 6 and r[6]]
    if not firsts or not lasts:
        return None
    return min(firsts), max(lasts)


def _overlap(a: tuple[str, str], b: tuple[str, str]) -> bool:
    """两个时段是否有交集。字符串按 "YYYY-MM-DD HH:MM:SS" 可直接比较大小。"""
    a0, a1 = str(a[0])[:19], str(a[1])[:19]
    b0, b1 = str(b[0])[:19], str(b[1])[:19]
    return not (a1 < b0 or a0 > b1)


def _account_span(username: str | None, victim_ip: str, t0: Any, t1: Any
                  ) -> tuple[str, str, list[str]] | None:
    """受害资产被攻击时，那个账号是什么时段在线的——**连同来源**一起返回。

    这是「攻击发生时人在不在」的直接证据，比笼统一句「窗口内」有用。
    查不到就返回 None，图上不写时间，绝不拿窗口时间冒充。

    kinds 决定这句话能不能这么写：
      kinds 含「无线」「有线」→ 真有过会话记录，可以叫「在线时段」；
      kinds 只有「在线」    → 那是 wlt_maps 的绑定有效期（静态 IP 能横跨几个月），
                              不是在线证据，必须标成「绑定有效期」。
    """
    if not username:
        return None
    try:
        for life in utils.user_ip_lifecycles(username, t0, t1):
            if life.get("ip") == victim_ip and life.get("start") and life.get("end"):
                return life["start"], life["end"], list(life.get("kinds") or [])
    except Exception as exc:  # noqa: BLE001 - 附属信息，查不到不影响报告
        utils.record_error("graph", "account_span", f"{type(exc).__name__}: {exc}")
    return None


def analyze_inbound(
    attacker_ip: str,
    alert_time: Any,
    victim_ip: str,
    window_hours: float | None = None,
    report_path: str | None = None,
    risk_score: int | None = None,
    category: str | None = None,
    dst_port: int | None = None,
    src_port: int | None = None,
    kind: str = "inbound",
    *,
    fixed_device_trace: Callable[[datetime, datetime], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    window_hours = window_hours if window_hours is not None else config.WINDOW_HOURS
    base = parse_ts(alert_time)
    t0, t1 = utils.window(base, window_hours)
    t0s, t1s = fmt(t0), fmt(t1)

    if report_path is None:
        safe = f"{attacker_ip}_{victim_ip}".replace(":", "_")
        report_path = str(
            utils.ensure_dir(Path(config.REPORT_DIR) / "inbound") / f"inbound_{safe}_{datetime.now():%Y%m%d_%H%M%S%f}.md"
        )

    label = utils.category_label(category)
    # 横向（校内 → 校内）复用这套分析，但抬头不能还写“外部 → 内部”：
    # 那会让看报告的人以为源在校外，方向判反了整段结论都跟着错。
    lateral = kind == "lateral"
    md = Md(f"{'横向' if lateral else '入向'}事件分析报告（{label}）")
    md.p(f"- **核心线索**: {'内部' if lateral else '外部'} `{attacker_ip}` → 内部 `{victim_ip}`")
    if lateral:
        md.p(f"- **事件类别**: `{label}`：校内到校内，先判断是不是已经进来在横向移动")
    else:
        md.p(f"- **事件类别**: `{label}`"
             + ("：外到内，先判断有没有打进去" if category != "misuse"
                else "：外到内，按违规外联看待，重点不是「有没有打进去」，而是「是谁在往外连」"))
    md.p(f"- **基准时间**: `{fmt(base)}`（窗口 ±{window_hours:g} 小时）")
    md.p(f"- **分析窗口**: `{t0s}` ~ `{t1s}`")

    # ---------------- 1~5. 取证据（并发）----------------
    # 这几路互不依赖：受害资产归属（认证库）、受击画像、攻击者扩散、封禁。
    # 串着问的时候，一份入向报告 12 秒里 11.4 秒都在等数据库；并发发出去，
    # 总耗时从"五段相加"变成"最慢那一段"。任何一路失败都只是少一条证据，
    # 由下面各自按空值处理（画像/扩散失败 → 空列表，归属失败 → None）。
    def _victim_ident() -> tuple[dict | None, list]:
        # 必须传 at=base：动态-BRAS / 轮转公网地址一天换十几个人，不带时刻会把受击后
        # 几小时才上线的人（甚至占位符 N/A）当成受害者。
        who = utils.identity_by_ip(victim_ip, t0, t1, at=base)
        if who is not None:
            if who.get("ambiguous_accounts"):
                names = "、".join(who["ambiguous_accounts"][:5])
                return who, [f"认证库命中但账号不唯一：`{victim_ip}` 在受击时刻有 "
                             f"{len(who['ambiguous_accounts'])} 个账号同时在线（{names}），不猜测"]
            if who.get("username"):
                return who, [f"直连命中认证库（覆盖受击时刻）：{victim_ip} → {who['username']}"]
            chain_notes = [f"认证库里有 `{victim_ip}` 的记录，但受击时刻**没有绑定有效个人账号**"
                           "（常见于服务器资产、访客/哑终端，或认证仅登记了 MAC）"]
            near = utils.identity_by_ip(victim_ip, t0, t1)
            if near and near.get("username"):
                chain_notes.append(
                    f"同窗口其它时段该地址曾归属 `{near['username']}`，但受击时刻不在其会话区间内，"
                    "不能将该次受击归因到该账号"
                )
            return who, chain_notes
        fixed_options = {"direct_only": True} if fixed_device_trace is not None else {}
        resolved = utils.resolve_identity(victim_ip, None, t0, t1, at=base, **fixed_options)
        return resolved.get("identity"), resolved.get("chain", [])

    # 整天的时间范围，用来单独看"这个攻击者当天一共打到多少个目标"。
    day0 = base.replace(hour=0, minute=0, second=0, microsecond=0)
    day0s, day1s = fmt(day0), fmt(day0 + timedelta(days=1))

    (victim, victim_chain), profile, spread, banned, day_spread = utils.pmap([
        _victim_ident,
        lambda: _victim_profile(victim_ip, t0s, t1s),
        lambda: _attacker_spread(attacker_ip, t0s, t1s, exclude_ip=victim_ip),
        lambda: _ban_record(attacker_ip),
        lambda: _attacker_spread(attacker_ip, day0s, day1s),
    ])
    profile = profile or []
    spread = spread or []
    day_spread = day_spread or []
    victim_chain = victim_chain or []
    attackers = {r[1] for r in profile if len(r) > 1}
    targets = {r[0] for r in spread if r}

    # ---------------- 6. 风险标签 ----------------
    risk_tags: list[str] = []
    if len(attackers) > 5:
        risk_tags.append(f"同一资产在窗口内被 {len(attackers)} 个不同源地址攻击，疑似分布式扫描/攻击")
    if len(targets) > 3:
        risk_tags.append(f"攻击者横向触达 {len(targets)} 个校内目标，疑似全网段扫描")
    if banned:
        risk_tags.append("该攻击者已在封禁库中，属重复攻击")
    if not profile:
        risk_tags.append("窗口内未取到针对该资产的告警，可能窗口过窄或日志缺失")

    # ---------------- 7. 时段对照 ----------------
    # 三个时段放在一起才有意义：攻击者打了多久、资产被打了多久、那个账号在不在线。
    # 账号不在线的时段里资产仍在被攻击，说明这个 IP 可能已经换人，归属要打问号。
    atk_rows = [r for r in profile if len(r) > 6 and r[1] == attacker_ip]
    atk_span = _bounds(atk_rows) or (fmt(base), fmt(base))
    vic_span = _bounds(profile) or atk_span
    hits = sum(int(r[4] or 0) for r in atk_rows)
    acct_span = _account_span((victim or {}).get("username"), victim_ip, t0, t1)
    # 只有真的会话记录才能拿来判"攻击时人在不在"；绑定有效期跟在线无关，
    # 拿它去判会把"地址固定绑了这个人"误读成"这个人当时在线"。
    span_is_binding = bool(acct_span) and set(acct_span[2]) <= {"在线"}
    offline_during_attack = (
        bool(acct_span) and not span_is_binding and not _overlap(acct_span, vic_span)
    )
    if offline_during_attack:
        risk_tags.append("账号在线时段与受击时段不重叠，该 IP 可能在攻击期间已换人")

    # ---------------- 8. 报告 ----------------
    # 资产类型判定走在最前面：它决定这份报告能不能谈"设备"。
    # 依据只有一份——八类公网 IP 清单的终判表（utils.ip_verdict）。
    # 之前这里直接调 device_trace，把 NAT 出口当成服务器写"接入口"，等于指错机器。
    verdict = utils.ip_verdict(victim_ip)
    shared_exit = bool(verdict.get("shared"))

    # 共用出口：出口本身指不到人，但端口+时刻指得到。这里先把要反查的端口备齐。
    # 优先用触发报告的那条告警的目的端口；没有就退回该攻击者在窗口内打过的端口。
    ports_for_reverse: list[int] = []
    if dst_port not in (None, "", 0, "0"):
        try:
            ports_for_reverse.append(int(dst_port))
        except (TypeError, ValueError):
            pass
    if not ports_for_reverse:
        for row in profile:
            if len(row) > 3 and row[1] == attacker_ip:
                for tok in str(row[3]).strip("[]").split(","):
                    tok = tok.strip()
                    if tok.isdigit():
                        ports_for_reverse.append(int(tok))
    ports_for_reverse = list(dict.fromkeys(ports_for_reverse))[:8]
    reverse_rows = (_reverse_shared(victim_ip, ports_for_reverse, attacker_ip, src_port,
                                    base, t0, t1)
                    if (shared_exit and ports_for_reverse) else [])

    # 设备侧追溯放在归属表之前：服务器没有登录账号，认证库查不到人，
    # 但它在交换机 ARP/MAC 表里一定有痕迹。这张表的 MAC/接入位置要能用上它，
    # 否则同一份报告里"账号表说未查到、设备节说查到了"，两套话各说各的。
    # 共用出口不做：追出来的是 NAT 网关的 MAC，写进报告只会让人去错机房。
    if shared_exit:
        device = {}
    elif fixed_device_trace is not None:
        device = fixed_device_trace(t0, t1)
    else:
        device = utils.device_trace(victim_ip, t0s, t1s)

    # 共用出口不画溯源图：图上的"受害资产"会被读成一台机器，
    # 而它实际是上千个用户的公共出口，画出来就是误导。
    if graph.should_draw(risk_score) and not shared_exit:
        graph_conf = (
            "时段存疑" if offline_during_attack
            else ("精确" if victim and victim.get("username") else "未归属")
        )
        model = graph.build_inbound(
            attacker_ip, victim_ip, victim,
            distinct_attackers=len(attackers), spread_targets=len(targets),
            window=f"{t0s} ~ {t1s}",
            confidence=graph_conf,
            attacker_time=atk_span, victim_time=vic_span,
            account_time=acct_span, hits=hits,
            lateral=(kind == "lateral"),
        )
        md.section("攻击路径图")
        try:
            art = graph.save(model, report_path)
            md.image(art["png"], "横向溯源图" if kind == "lateral" else "入向溯源图")
        except Exception as exc:  # noqa: BLE001 - 画图失败不能拖垮报告
            utils.record_error("graph", "inbound", f"{type(exc).__name__}: {exc}")
            md.p(f"- *溯源图生成失败：{exc}*")

    md.section("受害资产归属")
    md.table(
        ["维度", "结果"],
        [
            ("地址", f"`{victim_ip}`"),
            ("类型判定", f"`{verdict['kind']}`" if verdict["kind"] else "八类清单未收录"),
            ("判据来源", verdict["source"]),
            ("判据", verdict["evidence"] or verdict["reason"] or "—"),
            ("能否当一台设备", "不能：地址背后有多台设备/多个用户" if shared_exit
                               else ("能：地址固定对应单台设备" if verdict["kind"] else "未确认")),
        ],
    )
    if shared_exit:
        md.note(
            "IMPORTANT",
            f"`{victim_ip}` 是**共用出口**（{verdict['reason']}），不是一台具体设备。"
            "本报告因此**不做设备定位**——对这个地址谈 MAC、交换机端口、VLAN 都没有意义，"
            "它背后是一群人。外部打这个地址的某个端口时，流量实际落在出口后面的**某一个用户**身上，"
            "要查清是谁必须拿「目的端口 + 时刻」做反查："
            f"`python trace_tool.py {victim_ip} --port <目的端口> --time \"<告警时刻>\"`。",
        )

    if device.get("query_failed"):
        md.note(
            "WARNING",
            f"设备库这次**没有查通**（{device.get('error') or '未知原因'}）。"
            "报告里凡是写「未查到 MAC / 接入位置」的地方，都是**查询失败**，"
            "不代表这台设备在交换机里没有记录——换一次重跑或用设备库手工确认。",
        )

    if victim and victim.get("username"):
        rows_owner = [
            ("IP", f"`{victim_ip}`"),
            ("账号", f"`{victim['username']}`"),
            # MAC / 接入位置先看认证库，没有就回退到设备库（ARP/MAC 表）——
            # 静态地址在认证库里往往没有 MAC，但交换机一定看得到它。
            ("MAC", f"`{victim.get('mac') or device.get('mac') or '未查到'}`"),
            ("接入位置", victim.get("location") or device.get("location") or "未查到"),
            ("定位路径", " / ".join(victim_chain)),
        ]
        if acct_span:
            if span_is_binding:
                rows_owner.append(
                    ("绑定有效期（静态绑定，不代表当时在线）", f"{acct_span[0]} ~ {acct_span[1]}")
                )
            else:
                rows_owner.append(("账号在线时段", f"{acct_span[0]} ~ {acct_span[1]}"))
            rows_owner.append(("受击时段", f"{vic_span[0]} ~ {vic_span[1]}"))
        md.table(["维度", "结果"], rows_owner)
        if victim.get("mac_from_switch"):
            md.note("WARNING", "该 MAC 取自核心交换机端口，属设备自身 MAC，不能作为终端 MAC 使用。")
        if offline_during_attack:
            md.note(
                "IMPORTANT",
                f"账号 `{victim['username']}` 的在线时段（{acct_span[0]} ~ {acct_span[1]}）"
                f"与受击时段（{vic_span[0]} ~ {vic_span[1]}）**不重叠**。"
                "也就是说攻击发生时这个 IP 未必属于该账号——很可能是 DHCP/NAT 复用后地址换了人。"
                "请勿直接按「该账号被攻击」处置，应先确认攻击时刻该 IP 的实际持有者。",
            )
    else:
        if shared_exit:
            md.p(f"- `{victim_ip}` 是共用出口，本身不对应某个账号；"
                 "**具体是谁被打了，看下一节的端口级反查**。")
        else:
            md.p(f"- 未能将 `{victim_ip}` 归属到具体账号（可能是服务器资产、哑终端或已下线）。")
        if victim_chain:
            # 共用出口上不带端口的归属必定"多个候选"，那行结论会和下一节的
            # 端口级反查打架（一个说查不出、一个说查到了），所以这里不重复。
            chain = victim_chain
            if shared_exit:
                chain = [c for c in victim_chain if not c.startswith("归因存疑")]
                if chain:
                    md.p("- *下面是不带端口的粗归属，仅供参考；能采信的结论在下一节。*")
            if chain:
                md.bullets(chain)
        # 服务器没有登录账号，认证库本来就查不到人，但它在交换机的 ARP/MAC 表里一定有痕迹。
        # 于是改用设备库继续往下追：IP → MAC → 交换机端口 → VLAN。
        #
        # 前提是"这个地址只代表一台设备"。共用出口不满足这个前提：清单里
        # 210.45.118.13 背后是上千个内网源，追出来的 MAC 是 NAT 网关的 MAC，
        # 端口是网关的上联口——写进报告只会让人去错机房。
        if shared_exit:
            md.section("NAT 端口级反查")
            if reverse_rows:
                md.p("- 按告警的**目的端口 + 时刻**反查 NAT 日志，定位内网落点与账号：")
                md.table(
                    ["告警目的端口", "反查到的内网地址", "账号", "接入位置", "时间差", "判定"],
                    [
                        (str(r["port"]), f"`{r['inner']}`" if r["inner"] else "—",
                         f"`{r['user']}`" if r["user"] else "—",
                         r["where"] or "—",
                         f"{r['gap']} 秒" if r["gap"] is not None else "—",
                         r["verdict"])
                        for r in reverse_rows
                    ],
                )
                hit = [r for r in reverse_rows if r["user"] and "可采信" in r["verdict"]]
                if hit:
                    md.note(
                        "IMPORTANT",
                        "上面这些是**经端口级反查确认**的落点，可以按账号处置；"
                        "其余行不唯一或超出容差，只能作为线索，不能据此找人。",
                    )
                else:
                    md.note(
                        "WARNING",
                        "这次反查没有拿到可采信的落点（不唯一 / 超出容差 / 无记录）。"
                        "共用出口上的端口会被反复复用，没有唯一证据时**不要按 IP 或端口猜人**。",
                    )
            else:
                md.p("- *本条事件没有带目的端口，无法做端口级反查。*")

    if device.get("mac"):
        rows_dev = [
            ("MAC", f"`{device['mac']}`" + (f"（{device['vm_vendor']} 虚拟网卡 OUI）" if device.get("vm_vendor") else "")),
            ("ARP 所在设备", f"`{device['arp_on']}`"),
            ("VLAN", _vlan_text(device)),
            ("端口判定", device.get("note") or "未判定"),
        ]
        if device.get("wireless") and device["wireless"].get("ap_display"):
            wl = device["wireless"]
            rows_dev.append(("无线控制器定位", f"AP `{wl['ap_display']}`" + (f"（AC `{wl['ac']}`）" if wl.get("ac") else "")))
        if device.get("ipv6"):
            v6_str = "、".join(f"`{x['ipv6']}`" for x in device["ipv6"][:3])
            rows_dev.append(("双栈 IPv6 佐证", v6_str))
        if device.get("descend") and device.get("verdict") == "trunk":
            rows_dev[3] = ("端口判定", "该 MAC 在多台设备上出现在上联/trunk 口；按 L3 设备报的端口逐跳的结果见下表")
        if device.get("access"):
            acc = device["access"]
            v_tag = device.get("verdict")
            label = (
                "最可能的接入口" if v_tag == "direct"
                else ("虚拟化宿主机物理口" if v_tag == "hypervisor" else "最接近的上联口")
            )
            rows_dev.insert(3, (label,
                                f"`{acc['device']}` {acc['port']}"
                                + (f"（该端口挂 {acc['macs']} 个 MAC）" if acc.get("macs", -1) >= 0 else "")))
        md.section("设备侧定位（服务器/无账号终端专用）")
        md.table(["维度", "结果"], rows_dev)
        if device.get("arp_port"):
            md.p(f"- L3 设备 `{device.get('arp_on')}` 的 ARP 表直接记着"
                 f"「VLAN `{device.get('arp_vlan') or '?'}` / 端口 `{device['arp_port']}`」，"
                 f"下面以这个端口为起点逐跳往下找。")
        hops = device.get("descend") or []
        if hops:
            md.p(f"**逐跳反查**（{device.get('descend_window', '采集窗口')}，"
                 f"自 `{device.get('descend_start', '')}` 起）")
            md.table(
                ["层", "设备 / 端口", "该口 MAC 数", "往下走的依据", "结果"],
                [
                    (
                        str(i),
                        f"`{h['device']}` / {h['port']}" + (f"（成员 `{h['member_port']}`）" if h.get("member_port") else ""),
                        str(h["macs"]) if h.get("macs") is not None else "查询失败",
                        (h.get("desc") or "—")
                        + ("（LLDP 兜底）" if h.get("peer_src") == "lldp" else ""),
                        _HOP_VERDICT.get(h.get("verdict", ""), h.get("verdict", "")),
                    )
                    for i, h in enumerate(hops, 1)
                ],
            )
            last = hops[-1]
            if last.get("verdict") == "access":
                md.note(
                    "IMPORTANT",
                    f"已经走到接入口：`{last['device']}` `{last['port']}`"
                    f"（该口只挂 {last['macs']} 个 MAC）。这是**设备级定位**，"
                    f"要落到具体机器还需要机房台账确认这个口接的是哪台机柜。",
                )
            elif last.get("verdict") == "aggregate":
                md.note(
                    "IMPORTANT",
                    f"逐跳停在聚合口：`{last['device']}` `{last['port']}`。"
                    f"{last.get('note') or ''}"
                    f"换句话说，能确认的只是「这条 MAC 的流量走这条聚合链路」，"
                    f"**不能**据此认定某台终端就接在这个口上——聚合口是多条物理链路捆出来的，"
                    f"要落到具体设备得看对端设备或机房台账。",
                )
            elif device.get("verdict") != "hypervisor":
                md.note(
                    "WARNING",
                    f"逐跳停在 `{last['device']}` `{last['port']}`：{last.get('note') or '没有更多线索'}。"
                    + ("可以确定的是它在这个二层域里，**不能**把某一台交换机当成它的接入口。"
                       if last.get("verdict") == "stale" else ""),
                )
        if device.get("verdict") == "hypervisor" and device.get("access"):
            acc = device["access"]
            md.note(
                "IMPORTANT",
                f"该资产 MAC 属于 **{device.get('vm_vendor')}** 虚拟网卡段，且物理链路末端"
                f" `{acc['device']}` `{acc['port']}`（承载 {acc.get('macs')} 个 MAC）已无下游纳管交换机——"
                "说明**物理宿主机接入口已锁定**，下一步请直接在该机房虚拟化管理平台（如 vCenter / OpenStack / KVM）按 IP 或 MAC 检索对应虚拟机。",
            )
        elif device.get("verdict") == "trunk":
            if hops:
                md.note(
                    "IMPORTANT",
                    "候选端口全部是上联/trunk 口（挂着较多 MAC），所以**不能**把其中任何一个"
                    "写成这台机器的独占接入口。上面已经按「L3 设备报的端口 → 端口描述/聚合口成员/LLDP」往下逐跳，"
                    "走到哪一层、因为什么停下都列在表里；再要往下就只能靠机房台账或虚拟化平台。",
                )
            else:
                md.note(
                    "IMPORTANT",
                    "这个 MAC 在多台交换机的端口上都能看到，且这些端口都挂着较多 MAC——"
                    "说明它们不是单机独占接入口，而是上联口或虚拟化宿主机的 trunk 口。"
                    "因此**无法单凭 MAC 表定位到具体机器接在哪个物理口**，需要结合虚拟化平台"
                    "或机房台账确认。上面的「最接近的上联口」只是这一层最接近的线索。",
                )
        elif device.get("verdict") == "direct":
            conf = str(device.get("confidence") or "")
            if conf.startswith("低"):
                md.p(f"- 该端口只挂 1 个 MAC，但**这不足以断定设备接在此口**：{conf}。"
                     "上面的端口只是这一层最接近的线索，需结合机房台账或虚拟化平台确认。")
            else:
                md.p("- 该端口只挂极少数 MAC，可以认为这台设备就接在这个物理口上。")

        if not (victim and victim.get("username")):
            mac_clues = utils.identity_by_mac(device["mac"])
            if mac_clues:
                md.p("- **曾关联该 MAC 的历史账号/台账线索**（仅作资产责任人排查参考，非受击当刻实名认定）：")
                md.table(
                    ["账号", "关联地址/来源", "起始时间", "最后更新"],
                    [(c["username"], c["ip"], c["start"], c["last"]) for c in mac_clues[:5]],
                )
    elif device.get("verdict") == "routed" and device.get("route"):
        rt = device["route"]
        md.section("设备侧定位（三层路由边界）")
        v_disp = utils.format_vlan(rt.get("vlan"), rt.get("vlan_name") or "")
        rows_rt = [
            ("核心路由设备", f"`{rt['router']}`"),
            ("最长匹配网段", f"`{rt['matched_cidr']}`（协议 `{rt.get('protocol') or '未知'}`）"),
            ("出接口 / VLAN", f"`{rt.get('interface') or '—'}`" + (f" / VLAN {v_disp}" if v_disp else "")),
            ("下一跳网关", f"`{rt.get('next_hop') or '直连'}`"
                           + (f"（核心侧端口 `{rt['next_hop_port']}`）" if rt.get("next_hop_port") else "")),
        ]
        if rt.get("next_hop_desc"):
            rows_rt.append(("下一跳链路描述", f"`{rt['next_hop_desc']}`"))
        if rt.get("next_hop") and rt.get("next_hop") != "0.0.0.0":
            rows_rt.append(("下一跳纳管状态", utils.ledger_clause(rt.get("next_hop_ledger"))))
        md.table(["维度", "结果"], rows_rt)
        md.note(
            "NOTE",
            f"交换机 ARP 表未直接采集到 `{victim_ip}`，但核心三层路由表已将其锁定至上述分校区/子网边界网关；"
            "请结合该下一跳防火墙/路由器的本地 ARP 表或机房 IPAM 台账定位具体主机。",
        )
    elif device.get("error"):
        md.p(f"- *设备侧定位未命中：{device['error']}*")

    md.section("靶标受击画像")

    # 共用出口先做一遍「这一条打在谁身上」，再画画像：公网地址不是靶标，人才是。
    # 若端口反查未拿到可采信落点，绝不能把同一 CGNAT 出口上其他无关师生的账号/MAC 罗列出来，
    # 而是严格退回只展示「本次攻击源 attacker_ip 对该出口发起的告警」。
    shared_victims: list[dict[str, Any]] = []
    unparsed = 0
    focus = None
    matched: list[dict[str, Any]] = []
    effective_names: set[str] = set()
    effective_actions: set[str] = set()

    if shared_exit:
        for r in reverse_rows:
            if r.get("inner") and "可采信" in str(r.get("verdict")):
                focus = r
                break
        if focus:
            shared_victims, unparsed = _shared_profile(victim_ip, t0s, t1s)
            for v in shared_victims:
                if (focus.get("mac") and v["mac"] == focus["mac"]) \
                        or (not focus.get("mac") and focus.get("user")
                            and v["user"] == focus["user"]) \
                        or (not focus.get("mac") and not focus.get("user")
                            and v["ip"] == focus["inner"]):
                    matched.append(v)
            if not matched:
                matched = [v for v in shared_victims if v["ip"] == focus.get("inner")]

    if shared_exit and matched:
        v = matched[0]
        ident = [f"`{v['ip']}`"]
        if v["mac"]:
            ident.append(f"MAC `{v['mac']}`")
        if v["user"]:
            ident.append(f"账号 `{v['user']}`")
        md.p("- 按上节端口级反查确认的落点，仅统计落在 " + " · ".join(ident) + " 上的告警：")
        md.table(
            ["攻击手法", "攻击源", "目标端口", "次数", "首次", "末次", "级别", "动作"],
            [
                (f"`{r['name']}`", r["src"],
                 _fmt_ports(len(r["ports"]), ",".join(str(p) for p in r["ports"][:3])),
                 str(r["c"]), r["first"], r["last"], r["sev"], r["act"])
                for r in v["rows"]
            ],
        )
        effective_names = {r["name"] for r in v["rows"]}
        effective_actions = {r["act"] for r in v["rows"] if r.get("act")}
    elif shared_exit:
        scoped_profile = [r for r in profile if len(r) > 8 and r[1] == attacker_ip]
        md.p("- 未拿到唯一可采信的内网落点；为避免混入同出口其他用户的无关流量，"
             f"下表仅列出本次攻击源 `{attacker_ip}` 对 `{victim_ip}` 触发的告警。")
        if scoped_profile:
            md.table(
                ["攻击手法", "攻击源", "目标端口", "次数", "首次", "末次", "级别", "动作"],
                [
                    (f"`{r[0]}`", r[1], _fmt_ports(r[2], r[3]), r[4], r[5], r[6], r[7], r[8])
                    for r in scoped_profile[:15]
                ],
            )
            effective_names = {r[0] for r in scoped_profile}
            effective_actions = {r[8] for r in scoped_profile if len(r) > 8}
        else:
            md.p("- *窗口内未取到该攻击源针对本出口的告警记录。*")
    elif profile:
        md.p(f"- 窗口内共有 **{len(attackers)}** 个不同源地址对 `{victim_ip}` 发起攻击，"
             f"按「手法 x 攻击源」聚成 **{len(profile)}** 类。")
        if victim and victim.get("username"):
            v_kind = str(verdict.get("kind") or "")
            if v_kind.startswith("静态"):
                md.p(f"- 该地址是**独占/静态绑定**（账号 `{victim['username']}`），只有一台设备，"
                     f"因此上表 {len(attackers)} 个攻击源打的是同一台机器，可以合并看。")
            else:
                md.p(f"- 受击时刻（`{fmt(base)}`）该地址由账号 `{victim['username']}` 在线持有"
                     + (f"（地址类型 `{v_kind}`，窗口内跨时段告警可能涉及轮换前后的其他使用者）。"
                        if v_kind else "。"))
        shown = profile[:15]
        md.table(
            ["攻击手法", "攻击源", "目标端口", "次数", "首次", "末次", "级别", "动作"],
            [
                (f"`{r[0]}`", r[1], _fmt_ports(r[2], r[3]), r[4], r[5], r[6], r[7], r[8])
                for r in shown
            ],
        )
        if len(profile) > len(shown):
            md.p(f"- 另有 {len(profile) - len(shown)} 类低频手法未列出（完整清单见证据文件）。")
        effective_names = {r[0] for r in profile}
        effective_actions = {r[8] for r in profile if len(r) > 8}
    else:
        md.p("- *窗口内未发现针对该资产的其它告警。*")

    if effective_names:
        if effective_actions and all(a.startswith("Permit") for a in effective_actions):
            md.note(
                "NOTE",
                "窗口内全部为旁路检测（Permit & Logging），设备未做拦截。这既不代表攻击成功，"
                "也不代表无害，需结合终端侧实际进程判断。",
            )
        tunnel_names = [n for n in effective_names if any(k in n for k in ("ZeroTier", "FRP", "NPS", "Proxy_Tool"))]
        if tunnel_names:
            md.note(
                "IMPORTANT",
                f"告警家族涉及虚拟组网/内网穿透工具（{len(tunnel_names)} 类）。此类工具可能是用户自行安装的"
                "合法软件，也可能是绕过边界的通道；本环境该类告警日均百万级，单条告警不足以定性为攻击，"
                "应结合终端是否安装对应客户端、是否有授权来判断。",
            )
        if any(k in n for n in effective_names for k in ("RAT", "Backdoor", "Mining", "Stratum", "C2", "Botnet")):
            md.note(
                "IMPORTANT",
                "镜像/失陷类手法出现在「入向」方向，很可能是外部 C2 对**本机外联心跳的应答**，"
                "即受害主机才是发起方。请勿直接按「外部打内网」处置，应先核查该资产自身的外联流量"
                "（可用 `trace_tool.py` 先定位账号，再用 `analyze_outbound.py <账号>` 深挖外联），否则会漏掉真正的失陷主机。",
            )

    merged, escalated, hit_at = _spread_plan(spread) if spread else ([], [], {})
    day_targets = {r[0] for r in day_spread if r} if day_spread else set()
    day_hits = sum(int(r[3] or 0) for r in day_spread) if day_spread else 0
    beyond = len(day_targets - targets - {victim_ip})

    if spread or beyond > 0:
        md.section("攻击者横向扩散")
        if spread:
            def _disposition(dst: str) -> str:
                if dst in hit_at:
                    return "单独分析"
                return "已合并" if config.SPREAD_MERGE else "单独分析"

            md.table(
                ["目标 IP", "目标端口", "手法", "次数", "首次", "末次", "处置"],
                [(r[0], r[1], f"`{r[2]}`", r[3], r[4], r[5], _disposition(r[0]))
                 for r in spread[:40]],
            )
            if len(spread) > 40:
                md.p(f"- 表格仅列出前 40 行，完整清单共 {len(spread)} 行（覆盖范围按完整清单计算）。")
            md.p(f"- 除本次受害资产外，该攻击者在窗口内还触达 **{len(targets)}** 个目标。")
            if merged:
                md.p(
                    f"- 其中 **{len(merged)}** 个目标只被顺带扫到，其告警已合并进本报告"
                    f"（标记为已处理，**不再单独生成报告**）："
                    + "、".join(f"`{t}`" for t in merged[:20])
                    + ("……" if len(merged) > 20 else "")
                )
            if escalated:
                md.note(
                    "IMPORTANT",
                    f"下列 {len(escalated)} 个扩散目标命中了高危手法，**未合并**，已留在队列中单独出报告："
                    + "；".join(f"`{t}`（{hit_at[t]}）" for t in escalated[:8]),
                )
            md.p(
                "- 「已合并」只表示这些告警不会重复分析，**不等于已确认安全**："
                "本报告没有核查它们的账号归属、暴露端口和是否失陷。"
                "如需逐个核查，用 `trace_tool.py <IP>` 单独查其中任一个。"
            )
        if day_spread and beyond > 0:
            md.p(f"- 放宽至**全天**（00:00~24:00）：该攻击者共触达 **{len(day_targets)}** 个目标、"
                 f"**{day_hits}** 条告警，其中 **{beyond}** 个目标在本窗口之外。")
        if shared_exit:
            md.note(
                "NOTE",
                "这里的「目标」是**公网地址**。受害端是共用出口时，不同公网地址不等于不同的受害者，"
                "同一个公网地址也可能对应多个用户——按地址数只能判断「扫得广不广」，"
                "判断「打到了谁」要逐个做端口级反查。",
            )
    else:
        md.p(f"- 横向扩散：窗口及当日内 `{attacker_ip}` 仅针对 `{victim_ip}`，无校内横向扫描迹象。")

    if banned:
        md.section("历史封禁记录")
        md.table(
            ["服务", "端口", "攻击次数", "封禁开始", "封禁结束"],
            [(b[0], b[1], b[2], b[3], b[4]) for b in banned],
        )

    # ---------------- 8. 关联告警回传 ----------------
    # 注意：共享出口严禁按全出口 profile 回传认领（会把同出口上千名无关用户的受击事件吃掉）！
    related: list[dict[str, Any]] = []
    if not shared_exit:
        for row in profile:
            if len(row) < 6:
                continue
            related.append(
                {
                    "src_ip": row[1],
                    "dst_ip": victim_ip,
                    "dst_port": "",
                    "attack_name": row[0],
                    "bucket": parse_ts(row[5]).strftime("%Y-%m-%d %H:00:00"),
                    "reason": "victim-profile",
                }
            )
    for row in spread:
        if not row:
            continue
        related.append(
            {
                "src_ip": attacker_ip,
                "dst_ip": row[0],
                "dst_port": row[1],
                "attack_name": row[2],
                "bucket": parse_ts(row[4]).strftime("%Y-%m-%d %H:00:00"),
                "reason": "attacker-spread",
            }
        )

    errors = utils.take_errors()
    # 原始告警：单主机资产按受害 IP 列；共用出口绝不能裸拉整出口（会混入上千共用用户的告警），
    # 严格限定为本次攻击源 attacker_ip（或已确认靶标端口在基准时刻 ±容差窄窗内）的原始记录。
    if shared_exit:
        port_clause = ""
        if focus and focus.get("port"):
            tol_sec = max(int(config.NAT_MATCH_TOLERANCE), 60)
            at_s = fmt(base)
            port_clause = (
                f" OR (DstPort = {int(focus['port'])} "
                f"AND timestamp BETWEEN toDateTime('{at_s}') - INTERVAL {tol_sec} SECOND "
                f"AND toDateTime('{at_s}') + INTERVAL {tol_sec} SECOND)"
            )
        raw_rows = ch_soft(
            f"""
            SELECT toString(timestamp), toString(SrcIPAddr), toString(SrcPort),
                   toString(DstIPAddr), toString(DstPort), Protocol, AttackName,
                   Severity, Action, source_ip
            FROM logs_db.huawei_ips_logs
            WHERE DstIPAddr = toIPv4('{utils.check_ip(victim_ip)}')
              AND (SrcIPAddr = toIPv4('{utils.check_ip(attacker_ip)}'){port_clause})
              AND timestamp BETWEEN '{t0s}' AND '{t1s}'
            ORDER BY timestamp DESC
            LIMIT 50
            FORMAT TSV
            """
        )
        raw = [
            {
                "time": r[0], "src_ip": r[1], "src_port": r[2],
                "dst_ip": r[3], "dst_port": r[4], "protocol": r[5],
                "attack": r[6], "severity": r[7], "action": r[8],
                "device": r[9] if len(r) > 9 else "",
            }
            for r in raw_rows if len(r) >= 9
        ]
    else:
        raw = utils.raw_alerts(victim_ip, t0, t1, role="dst", limit=50)
    if raw:
        utils.alert_section(md, raw)
    evidence_raw = raw

    if errors:
        md.section("数据源异常与证据缺口")
        md.table(["类型", "上下文", "错误"], [(e["kind"], e["context"][:60], e["detail"][:120]) for e in errors])
        md.note("WARNING", "上述数据源查询失败，相关结论存在缺口。")
    md.raw("\n---\n")

    content = md.text()
    if report_path is None:
        safe = f"{attacker_ip}_{victim_ip}".replace(":", "_")
        sub_dir = "lateral" if kind == "lateral" else "inbound"
        report_path = str(
            utils.ensure_dir(Path(config.REPORT_DIR) / sub_dir) / f"{sub_dir}_{safe}_{datetime.now():%Y%m%d_%H%M%S%f}.md"
        )
    utils.save_report(report_path, content)

    # 共享出口若通过五元组端口反查唯一锁定了内网账号，同步回填 victim_identity 与 port_scoped 置信度；
    # 统计行数严格限制在该落点或当前攻击源（严禁把整个共享出口上千人的告警数算在一个目标头上）！
    eff_victim = victim
    eff_conf = "exact" if (victim and victim.get("username") and not offline_during_attack) else "none"
    if shared_exit:
        if matched:
            v0 = matched[0]
            eff_attack_rows = len(v0["rows"])
            eff_attackers = len({r["src"] for r in v0["rows"]})
            if v0.get("user") and not eff_victim:
                eff_victim = {"username": v0["user"], "mac": v0.get("mac") or "", "ip": v0.get("ip") or ""}
                eff_conf = "port_scoped"
        else:
            scoped_p = [r for r in profile if len(r) > 1 and r[1] == attacker_ip]
            eff_attack_rows = len(scoped_p)
            eff_attackers = 1 if scoped_p else 0
    else:
        eff_attack_rows = len(profile)
        eff_attackers = len(attackers)

    dev_acc = (device or {}).get("access") or {}
    dev_loc = (
        f"{dev_acc['device']} {dev_acc['port']}".strip()
        if dev_acc.get("device")
        else ((device or {}).get("location") or "")
    )

    evidence = {
        "kind": kind or "inbound",
        "is_nat_carrier": shared_exit,
        "subject": victim_ip,
        "attacker": attacker_ip,
        "alert_time": fmt(base),
        "window": [t0s, t1s],
        "report_path": str(report_path),
        "victim_identity": eff_victim,
        "victim_chain": victim_chain,
        "device_mac": (device or {}).get("mac") or "",
        "device_location": dev_loc,
        "attack_rows": eff_attack_rows,
        "distinct_attackers": eff_attackers,
        "spread_rows": len(spread),
        "spread_targets": len(targets),
        # 合并进本报告的目标（这些会被标记为已处理），以及因为高危而单列的目标
        "spread_merged": merged if config.SPREAD_MERGE else [],
        "spread_escalated": escalated,
        "spread_escalate_reason": hit_at,
        "banned": bool(banned),
        "risk_tags": [t for t in risk_tags if not (shared_exit and "不同源地址攻击" in t)],
        "related": related,
        "category": category or "other",
        "category_label": label,
        "confidence": eff_conf,
        "query_errors": errors,
    }
    evidence["raw_alerts"] = evidence_raw
    evidence["coverage_receipts"] = dict(aggregation.count_alert_rows(
        row for row in evidence_raw if row["src_ip"] == attacker_ip and row["dst_ip"] == victim_ip
    ))
    utils.save_evidence(report_path, evidence)
    return evidence


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="入向攻击分析")
    parser.add_argument("attacker_ip")
    parser.add_argument("alert_time")
    parser.add_argument("victim_ip")
    parser.add_argument("--hours", type=float, default=config.WINDOW_HOURS)
    parser.add_argument("--out", default=None)
    parser.add_argument("--dst-port", type=int, default=None, help="被攻击端口")
    parser.add_argument("--src-port", type=int, default=None,
                        help="攻击者源端口。不传的话共用出口只能按目的地址反查（弱证据），"
                             "传了才能按完整五元组判定「可采信」")
    args = parser.parse_args(argv)

    evidence = analyze_inbound(args.attacker_ip, args.alert_time, args.victim_ip,
                               args.hours, args.out,
                               dst_port=args.dst_port, src_port=args.src_port)
    print(f"[√] 报告: {evidence['report_path']}")
    print(f"    受击告警 {evidence['attack_rows']} 条 / 攻击源 {evidence['distinct_attackers']} 个 / 扩散目标 {evidence['spread_targets']} 个")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())
