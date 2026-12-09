"""把公网 IP 的类型判定逐条落到数据库证据上，产出终版清单。

输入：《公网IP_类型判定_明细.csv》（17,727 个校内公网 IP 的初步判定）
输出：`公网IP_类型判定_终版.csv`

原则：**初判只是线索，冲突时以数据库为准**。每个 IP 都要能回答一个问题——
"这一刻从这个地址出去的人，能不能用 IP 直接指认？"

证据源与判据（按优先级）：

| 优先级 | 证据 | 结论 |
| ---: | :--- | :--- |
| 0 | 地址落在访客无线池（202.141.180-191） | `NAT-访客共用`：固定公网 + 几十台不认证设备，只能按 MAC 定位 |
| 1 | `iwan_flow` 里该地址是 `nat_ip`，且背后挂着 ≥2 个内网源地址 | `NAT出口-CGNAT`：共享，必须按端口+时间反查 |
| 2 | 初判为 NAT出口 的线路出口（218.22.21.0/24、210.45.226.0/24），设备侧有 Vlan 配置 | `NAT出口-线路`：日志未接入，无法二次验证 |
| 3 | `netdev.bras_user_info` 当前快照里有该地址 | `动态-BRAS`：某一时刻只属于一个账号，但要按租期算 |
| 4 | `wlt_maps` 里有公网地址与账号的静态绑定 | `静态-绑定` |
| 5 | 认证库里同一个地址被 ≥2 个账号用过 | `动态-轮换`：地址会回收再分配 |
| 6 | `lan_statuses` 里绑定单一 MAC | `静态-有线` |
| 7 | 认证库里单账号单 MAC | `静态-独占`（初判动态则记 `动态-独占`） |
| 8 | 只在初判里出现，数据库查不到任何痕迹 | 保留初判，置信度降为"未证实" |

用法：

    python ip_type_audit.py --rebuild   # 重新拉证据并生成终版表
    python ip_type_audit.py --report    # 只看与初判的差异
"""
from __future__ import annotations

import argparse
import collections
import csv
import json
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

import config

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

DATA = BASE / "data"
REPORTS = BASE / "reports"
CACHE = BASE / "cache"

SRC = DATA / "公网IP_类型判定_明细.csv"
OUT = DATA / "公网IP_类型判定_终版.csv"
DIFF = REPORTS / "公网IP_类型判定_差异.md"

CACHE_FLOW = CACHE / "_cache_iwan_natip.json"
CACHE_HOST = CACHE / "_cache_host.json"
CACHE_LAN = CACHE / "_cache_lan.json"
CACHE_WLT = CACHE / "_cache_wlt.json"
CACHE_BRAS = CACHE / "_cache_bras.json"
CACHE_NATLOG = CACHE / "_cache_natlogs.json"
DEVICES = DATA / "公网IP固定校园设备清单.csv"

DAY_T0 = "2026-11-02 00:00:00"
DAY_T1 = "2026-11-03 00:00:00"
HOST_T0 = "2026-05-01 00:00:00"  # 认证库有 18 个月数据，窗口拉长才能看出地址轮换

# 初判里明确由设备配置支撑的线路出口
LINE_NAT = ("218.22.21.", "210.45.226.")

# 访客无线池（vlan195）。2026-11 实测：三个 /22 共 3,072 个地址、2,887 个在册，
# 每个地址背后 32–90 个 MAC，认证用户名一律 N/A。
# 它落在学校自有 /19 里，不单独判会被下面的规则按"BRAS 在线/台账单 MAC"
# 归成动态或静态，把一个几十台设备共用的出口说成"一台主机"。
GUEST_CIDRS = config.GUEST_NAT_CIDRS
_GUEST_NETS = None


def in_guest_pool(ip: str) -> bool:
    global _GUEST_NETS
    import ipaddress

    if _GUEST_NETS is None:
        _GUEST_NETS = [ipaddress.ip_network(c) for c in GUEST_CIDRS]
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _GUEST_NETS)


def is_owned(ip: str) -> bool:
    """是否落在学校自有 / 实测在用的公网段（不含运营商线路出口）。"""
    import ipaddress

    import config

    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    nets = [ipaddress.ip_network(c)
            for c in (config.CAMPUS_OWNED_CIDRS + config.CAMPUS_INFERRED_CIDRS)]
    return any(addr in n for n in nets)


def is_campus(ip: str) -> bool:
    """是否落在配置里的校内公网段。"""
    import ipaddress

    import config

    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in ipaddress.ip_network(c) for c in config.CAMPUS_PUBLIC_CIDRS)


def load_source() -> list[dict]:
    with SRC.open(encoding="utf-8-sig") as fh:
        return list(csv.DictReader(fh))


def _cache(path: Path, rebuild: bool, builder):
    if path.exists() and not rebuild:
        return json.loads(path.read_text(encoding="utf-8"))
    data = builder()
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    return data


def build_flow() -> dict[str, dict]:
    """iwan_flow：每个公网出口背后挂了多少内网源地址。"""
    import utils

    rows = utils.ch(f"""
        SELECT toString(nat_ip), count(), uniqExact(src_ip), uniqExact(nat_port),
               uniqExact(dest_ip), min(start_time), max(end_time)
        FROM logs_db.iwan_flow
        WHERE start_time BETWEEN '{DAY_T0}' AND '{DAY_T1}'
          AND toString(nat_ip) != '0.0.0.0'
        GROUP BY nat_ip FORMAT TSV""")
    return {
        r[0]: {"sessions": int(r[1]), "src_ips": int(r[2]), "ports": int(r[3]),
               "dsts": int(r[4]), "first": r[5], "last": r[6]}
        for r in rows
    }


def build_host() -> dict[str, dict]:
    """认证库：每个地址近 10 天被几个账号、几台设备用过。"""
    import utils

    # 认证库里大量记录的 username 是 'N/A'（终端没上报账号，比如部分有线/打印机）。
    # 把 'N/A' 当成一个账号算，会得出"这个 IP 只有一个账号、很固定"的错误结论——
    # 实测 202.141.183.193 有 82 个 MAC 却只有 1 个"账号"，就是 N/A 顶的。
    sql = ("SELECT ipv4, count(*),"
           " count(DISTINCT CASE WHEN username NOT IN ('N/A','n/a','','null','NULL','-')"
           "                     THEN username END),"
           " count(DISTINCT mac), min(start_time), max(last_time),"
           " SUM(CASE WHEN username IN ('N/A','n/a','','null','NULL','-') THEN 1 ELSE 0 END),"
           " LEFT(GROUP_CONCAT(DISTINCT domain ORDER BY domain SEPARATOR ','), 120)"
           " FROM host_histories"
           f" WHERE last_time >= '{HOST_T0}' GROUP BY ipv4")
    rows = utils.maria_soft(lambda cur: (cur.execute(sql), cur.fetchall())[1]) or []
    return {
        str(r[0]): {"sessions": int(r[1]), "users": int(r[2]), "macs": int(r[3]),
                    "first": str(r[4]), "last": str(r[5]), "anons": int(r[6]),
                    "domains": str(r[7] or "")}
        for r in rows
    }


def build_lan() -> dict[str, dict]:
    """有线台账：每个 IP 绑了哪些 MAC。"""
    import utils

    sql = ("SELECT ip, count(DISTINCT mac), count(*), max(last_time)"
           " FROM lan_statuses WHERE ip IS NOT NULL AND last_time >= '2026-10-30 00:00:00'"
           " GROUP BY ip")
    rows = utils.maria_soft(lambda cur: (cur.execute(sql), cur.fetchall())[1]) or []
    return {str(r[0]): {"macs": int(r[1]), "rows": int(r[2]), "last": str(r[3])} for r in rows}


def build_wlt() -> dict[str, list[str]]:
    """静态绑定表里的公网 IP，区分有效与过期。

    `wlt_maps` 共 23 万行，其中 21.9 万条已过期或已删除——不筛掉会把
    大量早就失效的固定 IP 当成"当前绑定"，实测影响 9 千多个地址。
    """
    import utils

    sql = ("SELECT ip, username, start_time, deleted_at IS NULL AND expired=0 AS ok "
           "FROM wlt_maps ORDER BY ip")
    rows = utils.maria_soft(lambda cur: (cur.execute(sql), cur.fetchall())[1]) or []
    out: dict[str, dict] = {"valid": {}, "expired": {}}
    for ip, user, start, ok in rows:
        if not ip:
            continue
        bucket = out["valid" if ok else "expired"]
        # 同一个 IP 可能有多条历史记录，保留最早那条有效绑定
        if str(ip) not in bucket or not bucket[str(ip)]:
            bucket[str(ip)] = {"user": str(user or ""), "since": str(start or "")}
    return out


def build_natlog() -> dict[str, dict]:
    """nat_logs：NAT 设备的真实会话日志，每个公网出口背后有多少内网源。

    这是比 iwan_flow 更完整的一手证据——iwan_flow 只覆盖 CGNAT 那一套设备，
    而 nat_logs 里能看到 210.45.118.x（eduroam 出口）、218.22.21.23、
    202.141.176.10 这些 iwan 里根本没有的共享出口。
    一天 15 亿行，只取三个小时窗口做聚类，共享池是稳定的。
    """
    import urllib.request
    import urllib.error

    import config

    def raw(q: str, timeout: int = 1800) -> str:
        req = urllib.request.Request(config.CH_URL.rstrip("/") + "/", data=q.encode("utf-8"))
        req.add_header("X-ClickHouse-User", config.CH_USER)
        req.add_header("X-ClickHouse-Key", config.CH_PASS or "")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            raise RuntimeError(exc.read().decode("utf-8", "replace")[:200]) from exc

    agg: dict[str, dict] = {}
    for t0, t1 in (("2026-11-02 02:00:00", "2026-11-02 03:00:00"),
                   ("2026-11-02 10:00:00", "2026-11-02 11:00:00"),
                   ("2026-11-02 20:00:00", "2026-11-02 21:00:00")):
        out = raw(f"""SELECT toString(nat_address), count(), uniqExact(source_address)
            FROM logs_db.nat_logs
            WHERE timestamp BETWEEN '{t0}' AND '{t1}'
            GROUP BY nat_address FORMAT TSV""")
        for line in out.strip().splitlines():
            ip, sess, srcs = line.split("\t")
            cur = agg.setdefault(ip, {"sessions": 0, "srcs": 0})
            cur["sessions"] += int(sess)
            cur["srcs"] = max(cur["srcs"], int(srcs))
    return agg


def build_bras() -> dict[str, dict]:
    """BRAS 当前在线地址快照（含所属账号）。"""
    import utils

    ts = utils.ch2("""SELECT max(collection_time) FROM netdev.bras_user_info
        WHERE collection_time > '2026-11-01 00:00:00' FORMAT TSV""")[0][0]
    rows = utils.ch2(f"""
        SELECT i.value AS ip, count(DISTINCT i.key), groupUniqArray(3)(u.value)
        FROM netdev.bras_user_info AS i
        LEFT JOIN (SELECT key, value FROM netdev.bras_user_info
                   WHERE collection_time='{ts}' AND path='username') AS u ON i.key=u.key
        WHERE i.collection_time='{ts}' AND i.path='ip_address'
        GROUP BY ip FORMAT TSV""")
    return {r[0]: {"sess": int(r[1]), "users": r[2], "snapshot": str(ts)} for r in rows}


def load_devices() -> dict[str, str]:
    """纳管网络设备清单：公网 IP → "名称（角色）"。

    这份清单来自 device_info 采集，是"这个地址是台设备"的硬证据。
    不放进证据链的话，设备管理口会因为被多个管理员登录、或换过网线，
    被下面的"多账号轮换/多 MAC"规则判成动态地址。
    """
    out: dict[str, str] = {}
    if not DEVICES.exists():
        return out
    with DEVICES.open(encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            ip = (row.get("公网 IP") or "").strip()
            if not ip:
                continue
            name = (row.get("设备名称") or "").strip()
            role = (row.get("设备角色") or "").strip()
            out[ip] = f"{name}（{role}）" if role else name
    return out


def classify(ip: str, declared: str, ev: dict) -> tuple[str, str, str, str]:
    """返回 (终判类型, 归属方式, 证据, 变更)。"""
    flow, host, lan, bras = ev["flow"], ev["host"], ev["lan"], ev["bras"]
    nlog = ev["natlog"]
    wlt = ev["wlt"]
    dev = ev.get("dev") or {}
    f, h, l, b, n = flow.get(ip), host.get(ip), lan.get(ip), bras.get(ip), nlog.get(ip)

    # 0. 访客无线池：固定公网地址 + 几十台不认证设备，本质是再一层 NAT。
    #    必须排在最前——它落在自有 /19 里，往下会被 BRAS 快照或台账判成
    #    "动态-BRAS"/"静态-有线"，把共用出口说成独立主机。
    if in_guest_pool(ip):
        return ("NAT-访客共用", "共享-多机",
                "vlan195 访客池：同一地址 32–90 个 MAC，账号一律 N/A，只能按 MAC 定位",
                "维持" if declared == "NAT-访客共用" else f"改判（初判 {declared}）")

    # 1. 被多个内网源共用——最硬的证据，初判说"静态"也必须推翻。
    #    iwan_flow 只覆盖 CGNAT 那套设备，nat_logs 才看得到 eduroam 出口和线路出口，
    #    两边取最大值。
    srcs = max(f["src_ips"] if f else 0, n["srcs"] if n else 0)
    if srcs >= 2:
        # 上百人共用 vs 一个单位几十台设备，追溯时的结论完全不同
        big = srcs >= 100
        # 运营商线路出口（218.22.21.x、218.104.71.166）地址不归学校，
        # 但校内流量从它出去，追溯上和校园出口同等对待
        if not is_owned(ip):
            kind = "NAT-线路出口"
        else:
            kind = "NAT-校园共用" if big else "NAT-单位出口"
        owner = "共享-多人" if big else "共享-多机"
        src_note = "iwan_flow" if (f and f["src_ips"] == srcs) else "nat_logs"
        sess = f["sessions"] if (f and f["src_ips"] == srcs) else (n["sessions"] if n else 0)
        extra = ""
        if ip in wlt["valid"]:
            # 固定 IP 仍然可以理解成"这个单位的出口"，绑定信息正好说明是谁
            who = wlt["valid"][ip]["user"] or "未记录"
            extra = f"；同时有有效固定IP绑定（{who}）"
        return (kind, owner,
                f"{src_note}：{srcs} 个内网源共用、{sess} 条会话{extra}",
                "维持" if declared in ("NAT出口", "NAT网关内侧") and not big
                else f"改判（初判 {declared}）")

    # 2. 线路出口里确实没有任何流日志的那几个，只能信设备配置
    if declared in ("NAT出口", "NAT网关内侧") and ip.startswith(LINE_NAT):
        return ("NAT-线路出口", "共享",
                "设备侧 Vlan 配置（盛网后门出口）；nat_logs 里没有该出口的会话，无法二次验证",
                "维持")

    # 2.5 纳管网络设备：地址性质由设备身份决定，不看它被谁登录过。
    #    必须排在 BRAS/轮换之前——设备管理口被多个管理员登录、或换过网线，
    #    后面几条都会把它判成"动态地址"，而它其实是一台交换机。
    if ip in dev:
        return ("静态-网络设备", "独享-固定",
                f"device_info：{dev[ip]}",
                "维持" if declared == "静态-网络设备" else f"改判（初判 {declared}）")

    # 3. BRAS 当前在线：某一时刻只归属一个账号
    if b:
        return ("动态-BRAS", "独享-限租期",
                f"BRAS 快照 {b['snapshot']}：在线地址，会话所属 {b['users'][:2]}",
                "维持" if declared in ("BRAS动态直分", "NAT网关内侧") else f"改判（初判 {declared}）")

    # 4. 静态绑定表
    if ip in wlt["valid"]:
        w = wlt["valid"][ip]
        who = w["user"] or "未记录账号"
        if "固定IP用户" in who:
            who = "（未登记真实账号）"
        return ("静态-绑定", "独享-固定",
                f"wlt_maps 有效绑定：{who}，自 {w['since'][:10]}",
                "维持" if declared.startswith("静态") else f"改判（初判 {declared}）")

    # 5. 同一地址在多个账号之间轮换：动态
    if h and h["users"] >= 2:
        return ("动态-轮换", "独享-限时刻",
                f"认证库：{h['users']} 个账号用过该地址、{h['macs']} 个 MAC、{h['sessions']} 次会话",
                "维持" if declared == "BRAS动态直分" else f"改判（初判 {declared}）")

    # 6. 认证库没账号、但设备换过：地址同样在回收
    if h and h["users"] == 0 and h["macs"] >= 2:
        return ("动态-轮换", "独享-限时刻",
                f"认证库无账号（域名 {h.get('domains') or '未知'}）、"
                f"{h['macs']} 个 MAC 先后用过该地址、{h['sessions']} 次会话",
                f"改判（初判 {declared}）")

    # 7. 有线台账里换过 MAC：地址被回收再分配
    if l and l["macs"] >= 2:
        return ("动态-轮换", "独享-限时刻",
                f"有线台账：{l['macs']} 个不同 MAC 先后用过该地址、{l['rows']} 条记录",
                "维持" if declared == "BRAS动态直分" else f"改判（初判 {declared}）")

    # 8. 一个账号挂几十台设备：实验室/公用账号
    #    只看 BRAS 之外的地址：BRAS 池本来就是租约制，"一个账号 + 多个 MAC"
    #    是 DHCP 回收的结果（用户换了设备、或地址被下一个租户拿到），
    #    不是多人共用一个账号。这类应落到下面的独占/轮换规则。
    if h and h["users"] == 1 and h["macs"] >= 4 and declared != "BRAS动态直分":
        return ("静态-共享账号", "独享-账号",
                f"认证库：单一账号、却有 {h['macs']} 个 MAC 用过该地址、{h['sessions']} 次会话（共用账号）",
                f"改判（初判 {declared}）")

    # 9. 有线台账单一 MAC（此时认证库已排除多设备的情况）
    if l and l["macs"] == 1 and declared != "静态-网络设备":
        return ("静态-有线", "独享-固定",
                f"有线台账：绑定 1 个 MAC、{l['rows']} 条记录（最后 {l['last']}）",
                "维持" if declared.startswith("静态") else f"改判（初判 {declared}）")

    # 10. 认证库只有一个设备、没有账号：只能指到设备
    if h and h["users"] == 0 and h["macs"] == 1:
        return ("静态-单设备", "独享-固定",
                f"认证库无账号（域名 {h.get('domains') or '未知'}）、仅 {h['macs']} 个 MAC、"
                f"{h['sessions']} 次会话（只能指到设备）",
                f"改判（初判 {declared}）")

    # 11. 认证库单账号单设备
    if h and h["users"] == 1:
        kind = "动态-独占" if declared == "BRAS动态直分" else "静态-独占"
        return (kind, "独享-固定",
                f"认证库：固定 1 个账号、{h['macs']} 个 MAC、{h['sessions']} 次会话",
                "维持" if declared.startswith("静态") == kind.startswith("静态") else f"改判（初判 {declared}）")

    # 8. 网络设备（初判已标明来源 device_info）
    if declared == "静态-网络设备":
        return ("静态-网络设备", "独享-固定", "初判来自 device_info 纳管设备清单", "维持")

    # 9. 曾经是固定 IP，但绑定已过期
    if ip in wlt["expired"]:
        return (declared, "未知",
                "wlt_maps 里有该地址的固定 IP 记录，但**已过期/已删除**，不能当作当前绑定",
                "未证实")

    # 10. 没证据：保留初判，标明未证实
    return (declared, "未知", "数据库里没有查到该地址的使用痕迹", "未证实")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true", help="重新从数据库拉取证据")
    ap.add_argument("--report", action="store_true", help="只输出差异报告")
    args = ap.parse_args(argv)

    src = load_source()
    ev = {
        "flow": _cache(CACHE_FLOW, args.rebuild, build_flow),
        "host": _cache(CACHE_HOST, args.rebuild, build_host),
        "lan": _cache(CACHE_LAN, args.rebuild, build_lan),
        "wlt": _cache(CACHE_WLT, args.rebuild, build_wlt),
        "bras": _cache(CACHE_BRAS, args.rebuild, build_bras),
        "natlog": _cache(CACHE_NATLOG, args.rebuild, build_natlog),
        "dev": load_devices(),
    }
    print(f"证据源：iwan 出口 {len(ev['flow'])} · 认证 {len(ev['host'])} · "
          f"有线 {len(ev['lan'])} · 有效绑定 {len(ev['wlt']['valid'])} · "
          f"BRAS 在线 {len(ev['bras'])} · NAT 日志出口 {len(ev['natlog'])}")

    declared_ips = {r["公网 IP"] for r in src}
    out_rows, tally, diffs = [], collections.Counter(), []

    # 清单只覆盖了一部分：库里实际在用的校内公网地址还有一万多个（202.141 整段、
    # 114.214.176-231 的 BRAS 地址池都不在清单里），必须补齐，否则"全部确定下来"
    # 只是一句空话。
    observed = (set(ev["flow"]) | set(ev["host"]) | set(ev["lan"])
                | set(ev["bras"]) | set(ev["natlog"]))
    extra_ips = sorted(ip for ip in observed if is_campus(ip) and ip not in declared_ips)
    src = src + [{"公网 IP": ip, "类型": "不在表内", "置信度": "",
                  "MAC": "", "VLAN": "", "接入交换机": "", "接入端口": ""}
                 for ip in extra_ips]

    for r in src:
        ip = r["公网 IP"]
        if r["类型"] != "不在表内" and not is_campus(ip):
            final, owner, evidence, diff = ("非校内（疑似误录）", "未知",
                                            "该地址不在校内任何公网段内，清单疑似误录", "改判（非校内）")
        else:
            final, owner, evidence, diff = classify(ip, r["类型"], ev)
        tally[(r["类型"], final)] += 1
        if diff.startswith("改判"):
            diffs.append((ip, r["类型"], final, evidence))
        out_rows.append({
            "公网 IP": ip, "初判类型": r["类型"], "初判置信度": r["置信度"],
            "终判类型": final, "归属方式": owner, "证据": evidence, "变更": diff,
            "MAC": r["MAC"], "VLAN": r["VLAN"],
            "接入交换机": r["接入交换机"], "接入端口": r["接入端口"],
        })

    added = len(extra_ips)

    if not args.report:
        with OUT.open("w", encoding="utf-8-sig", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(out_rows[0].keys()))
            w.writeheader()
            w.writerows(out_rows)

    print(f"\n终判分布（共 {len(out_rows)} 条，其中新增 {added} 条）：")
    for k, n in collections.Counter(r["终判类型"] for r in out_rows).most_common():
        print(f"  {k:<14} {n:>6}")

    print("\n初判 → 终判：")
    for (a, b), n in sorted(tally.items(), key=lambda x: -x[1]):
        print(f"  {a:<12} → {b:<14} {n:>6}" + ("" if a == b else "  ← 改判"))

    if diffs:
        print(f"\n改判明细（前 10 条，共 {len(diffs)} 条）：")
        for ip, old, new, e in diffs[:10]:
            print(f"  {ip:<16} {old:<12} → {new:<14} {e[:56]}")
        DIFF.write_text(
            "# 公网 IP 类型改判明细\n\n| IP | 初判 | 终判 | 证据 |\n| :--- | :--- | :--- | :--- |\n"
            + "\n".join(f"| {ip} | {o} | {n} | {e} |" for ip, o, n, e in diffs) + "\n",
            encoding="utf-8",
        )

    if not args.report:
        print(f"\n终版清单：{OUT}")
        if diffs:
            print(f"改判明细：{DIFF}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())