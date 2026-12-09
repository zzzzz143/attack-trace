"""公共基础库。

所有分析脚本共用：ClickHouse / MariaDB 访问、时间与网段处理、NAT 双向映射、
身份定位、报告拼装。

本模块内置两条「血的教训」护栏，违反会直接抛异常而不是静默返回空：
  1. 大表查询必须带字面量时间过滤（否则会扫百亿行，ClickHouse 报 TOO_MANY_ROWS）；
  2. iwan_flow 必须用 start_time 过滤（pkt_time 不在排序键上，过滤等于全表扫）。
"""

from __future__ import annotations

import concurrent.futures
import contextlib
from contextvars import copy_context
import copy
import csv
import functools
import ipaddress
import json
import os
import queue
import re
import threading
import time
import weakref
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterable, NamedTuple, Sequence

import pymysql
import requests
from requests.adapters import HTTPAdapter

import config
from evidence_snapshot import CURRENT as CURRENT_EVIDENCE

# --------------------------------------------------------------------------
# 错误与日志
# --------------------------------------------------------------------------
# 并发执行时每个 worker 的错误必须互相隔离，否则报告里的「数据完整性」
# 会把别的 worker 的失败算到自己头上。用线程局部存储而不是全局列表。
_LOCAL = threading.local()


def _error_bag() -> list[dict[str, Any]]:
    bag = getattr(_LOCAL, "errors", None)
    if bag is None:
        bag = []
        _LOCAL.errors = bag
    return bag


class CHError(RuntimeError):
    """ClickHouse 查询失败（含护栏拦截）。"""


class DBError(RuntimeError):
    """MariaDB 查询失败。"""


def log(msg: str) -> None:
    print(msg, flush=True)


def record_error(kind: str, context: str, detail: str, elapsed: float = 0.0) -> None:
    _error_bag().append(
        {"kind": kind, "context": context, "detail": detail, "elapsed": round(elapsed, 3)}
    )


def take_errors() -> list[dict[str, Any]]:
    """取走并清空**当前线程**的错误列表，供主控写入 run_metrics。"""
    bag = _error_bag()
    items = list(bag)
    bag.clear()
    return items


# --------------------------------------------------------------------------
# 护栏
# --------------------------------------------------------------------------
_TS_LITERAL = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}")
_BIG_TABLES = (
    "flow_logs",
    "iwan_flow",
    "nat_logs",
    "dnstrack_logs",
    "syslog_wlan_data",
    "huawei_ips_logs",
    "dnsquery",
    "sessions",
    "bras_user_info",
    "ac_client_info",
    "mac_table",
    "arp_table",
    "device_interfaces",
    "routing_table",
    "vlan_info",
    "lldp_neighbors",
    "ac_ap_info",
    "poe_status",
    "stp_status",
)


def guard_sql(sql: str) -> None:
    low = sql.lower().lstrip()
    if low.startswith(("describe ", "desc ", "show ")) or "system.parts" in low or "system.tables" in low:
        return
    if any(t in low for t in _BIG_TABLES) and not _TS_LITERAL.search(sql):
        raise CHError(
            "护栏拦截：大表查询缺少字面量时间过滤（形如 '2026-11-03 20:00:00'），"
            "会导致百亿行全表扫描。"
        )
    if "iwan_flow" in low and "pkt_time" in low and "start_time" not in low:
        raise CHError(
            "护栏拦截：iwan_flow 必须用 start_time 过滤；pkt_time 不在排序键上，"
            "用它会触发全表扫描（实测 10.5 亿行超限失败）。"
        )


# --------------------------------------------------------------------------
# ClickHouse
# --------------------------------------------------------------------------
_TSV_ESCAPES = {
    "\\t": "\t",
    "\\n": "\n",
    "\\r": "\r",
    "\\\\": "\\",
    "\\0": "\0",
}


def _unescape(cell: str) -> str:
    if "\\" not in cell:
        return cell
    return re.sub(r"\\[tnr0\\]", lambda m: _TSV_ESCAPES.get(m.group(0), m.group(0)), cell)


# 同时在飞的数据库请求上限（按三台独立物理/隧道后端分别设闸，彻底消除百亿流表慢查询对毫秒级认证库/设备库查询的跨库阻塞）。
_CH1_GATE = threading.Semaphore(max(1, int(getattr(config, "CH1_PARALLEL_MAX", getattr(config, "DB_PARALLEL_MAX", 8)))))
_CH2_GATE = threading.Semaphore(max(1, int(getattr(config, "CH2_PARALLEL_MAX", getattr(config, "DB_PARALLEL_MAX", 12)))))
_MARIA_GATE = threading.Semaphore(max(1, int(getattr(config, "MARIA_PARALLEL_MAX", 16))))
_DB_GATE = _CH1_GATE  # 兼容旧引用别名

_HTTP_SESSION_LOCK = threading.Lock()
_HTTP_SESSION: requests.Session | None = None
_UNIX_SESSIONS: dict[str, Any] = {}


def _build_pooled_http_session() -> requests.Session:
    sess = requests.Session()
    sess.trust_env = False  # 禁用每请求读取系统代理注册表/环境变量，消除 Windows 下隐性延迟
    pool_sz = max(32, int(getattr(config, "CH1_PARALLEL_MAX", 8)) + int(getattr(config, "CH2_PARALLEL_MAX", 12)) + 8)
    adapter = HTTPAdapter(pool_connections=8, pool_maxsize=pool_sz, max_retries=0)
    sess.mount("http://", adapter)
    sess.mount("https://", adapter)
    sess.headers.update({
        "Connection": "keep-alive",
        "Accept-Encoding": "gzip, deflate",
    })
    return sess


def _get_http_session(reset: bool = False) -> requests.Session:
    global _HTTP_SESSION
    if _HTTP_SESSION is not None and not reset:
        return _HTTP_SESSION
    with _HTTP_SESSION_LOCK:
        if reset and _HTTP_SESSION is not None:
            with contextlib.suppress(Exception):
                _HTTP_SESSION.close()
            _HTTP_SESSION = None
        if _HTTP_SESSION is None:
            _HTTP_SESSION = _build_pooled_http_session()
        return _HTTP_SESSION


def _get_unix_session(unix_socket: str, reset: bool = False) -> Any:
    with _HTTP_SESSION_LOCK:
        if reset and unix_socket in _UNIX_SESSIONS:
            old = _UNIX_SESSIONS.pop(unix_socket, None)
            if old is not None:
                with contextlib.suppress(Exception):
                    old.close()
        sess = _UNIX_SESSIONS.get(unix_socket)
        if sess is None:
            import requests_unixsocket
            sess = requests_unixsocket.Session()
            sess.trust_env = False
            sess.headers.update({"Connection": "keep-alive", "Accept-Encoding": "gzip, deflate"})
            _UNIX_SESSIONS[unix_socket] = sess
        return sess


def ch(sql: str, timeout: float | None = None) -> list[list[str]]:
    """执行 ClickHouse 查询，返回按 TSV 切分的行。

    Raises:
        CHError: 网络异常、HTTP 非 200、或触发护栏。
    """
    with _CH1_GATE:
        return _ch_ungated(sql, timeout=timeout)


def clickhouse_post(url: str, unix_socket: str = "", **kwargs: Any) -> requests.Response:
    call_kw = dict(kwargs)
    if getattr(config, "CH_HTTP_COMPRESSION", True):
        params = dict(call_kw.get("params") or {})
        params.setdefault("enable_http_compression", "1")
        call_kw["params"] = params

    if not unix_socket:
        sess = _get_http_session()
        try:
            return sess.post(url, **call_kw)
        except (requests.exceptions.ConnectionError, requests.exceptions.ChunkedEncodingError):
            # SSH 隧道空闲后旧 Keep-Alive 连接可能被对端静默关闭，重建连接池透明重试一次
            return _get_http_session(reset=True).post(url, **call_kw)

    from urllib.parse import quote, urlsplit

    endpoint = urlsplit(url)
    address = f"http+unix://{quote(unix_socket, safe='')}{endpoint.path or '/'}"
    if endpoint.query:
        address += f"?{endpoint.query}"
    u_sess = _get_unix_session(unix_socket)
    try:
        return u_sess.post(address, **call_kw)
    except (requests.exceptions.ConnectionError, requests.exceptions.ChunkedEncodingError):
        return _get_unix_session(unix_socket, reset=True).post(address, **call_kw)


def _ch_ungated(sql: str, timeout: float | None = None) -> list[list[str]]:
    sql = sql.strip().rstrip(";")
    guard_sql(sql)
    timeout = timeout or config.CH_TIMEOUT
    started = datetime.now()
    try:
        resp = clickhouse_post(
            config.CH_URL,
            config.CH_SOCKET,
            params={"user": config.CH_USER, "password": config.CH_PASS},
            data=sql.encode("utf-8"),
            timeout=timeout,
        )
    except Exception as exc:  # noqa: BLE001 - 需要把任何异常都变成统一错误
        elapsed = (datetime.now() - started).total_seconds()
        record_error("ch", sql[:120], f"{type(exc).__name__}: {exc}", elapsed)
        raise CHError(f"ClickHouse 请求失败: {type(exc).__name__}: {exc}") from exc

    elapsed = (datetime.now() - started).total_seconds()
    if resp.status_code != 200:
        detail = resp.text.strip()[:400]
        record_error("ch", sql[:120], f"HTTP {resp.status_code}: {detail}", elapsed)
        raise CHError(f"ClickHouse HTTP {resp.status_code}: {detail}")

    body = resp.text.strip()
    if not body:
        return []
    return [[_unescape(c) for c in line.split("\t")] for line in body.splitlines()]


def ch_soft(sql: str, timeout: float | None = None) -> list[list[str]]:
    """执行查询，失败时返回空列表（用于非关键证据源），错误仍会被记录。"""
    try:
        return ch(sql, timeout=timeout)
    except CHError:
        return []


def ch_scalar(sql: str, default: str = "") -> str:
    rows = ch_soft(sql)
    if not rows or not rows[0]:
        return default
    return rows[0][0]


# --------------------------------------------------------------------------
# 设备库（另一台 ClickHouse：交换机侧的 ARP / MAC / 拓扑）
# --------------------------------------------------------------------------
def ch2(sql: str, timeout: float | None = None) -> list[list[str]]:
    """查询设备库（netdev）。与日志库是两套服务，使用独立并发闸门 `_CH2_GATE`。"""
    with _CH2_GATE:
        return _ch2_ungated(sql, timeout=timeout)


def _ch2_ungated(sql: str, timeout: float | None = None) -> list[list[str]]:
    sql = sql.strip().rstrip(";")
    guard_sql(sql)
    timeout = timeout or config.CH2_TIMEOUT
    started = datetime.now()
    try:
        resp = clickhouse_post(
            config.CH2_URL,
            config.CH2_SOCKET,
            params={"user": config.CH2_USER, "password": config.CH2_PASS},
            data=sql.encode("utf-8"),
            timeout=timeout,
        )
    except Exception as exc:  # noqa: BLE001
        elapsed = (datetime.now() - started).total_seconds()
        record_error("ch2", sql[:120], f"{type(exc).__name__}: {exc}", elapsed)
        raise CHError(f"设备库请求失败: {type(exc).__name__}: {exc}") from exc

    elapsed = (datetime.now() - started).total_seconds()
    if resp.status_code != 200:
        detail = resp.text.strip()[:400]
        record_error("ch2", sql[:120], f"HTTP {resp.status_code}: {detail}", elapsed)
        raise CHError(f"设备库 HTTP {resp.status_code}: {detail}")
    body = resp.text.strip()
    if not body:
        return []
    return [[_unescape(c) for c in line.split("\t")] for line in body.splitlines()]


def ch2_soft(sql: str, timeout: float | None = None) -> list[list[str]]:
    """设备库查询，失败返回空列表。设备库是补充证据，连不上不能拖垮报告。"""
    if not config.DEVICE_DB:
        return []
    try:
        return ch2(sql, timeout=timeout)
    except CHError:
        return []


_CRED_RE = re.compile(r"(user=)[^&\s]*|(password=)[^&\s]*")


def _redact(text: object, limit: int = 200) -> str:
    """清掉异常文本里的库口令——报错会带出请求 URL，原样写进报告就是泄密。"""
    return _CRED_RE.sub(lambda m: (m.group(1) or m.group(2) or "") + "***", str(text))[:limit]


def ch2_probe(sql: str, timeout: float | None = None) -> tuple[list[list[str]] | None, str]:
    """设备库查询，返回 (行, 错误)。错误非空 = **没查通**，不是"没有数据"。

    ch2_soft 把失败和空结果都压成 []，报告于是写成"未查到"——读者会以为库里
    确实没有这条记录。要区分两者的地方（比如 IP→MAC 追溯）必须用这个：
    查失败就说查失败，别让它看起来像"这台设备不存在"。
    """
    if not config.DEVICE_DB:
        return None, "设备库未启用"
    try:
        return ch2(sql, timeout=timeout), ""
    except CHError as exc:
        return None, _redact(exc)


_ORIG_CH2_PROBE = ch2_probe
_NETDEV_DIR_LOCK = threading.Lock()
_NETDEV_DIR_CACHE: tuple[float, dict[str, tuple[str, int]], dict[str, str]] | None = None

# 常见虚拟化与云平台标准虚拟网卡 OUI（用于区分物理交换机上联 Trunk 与虚拟化宿主机物理直连口）
_HYPERVISOR_OUIS: dict[str, str] = {
    "005056": "VMware ESXi/vSphere",
    "000c29": "VMware ESXi/Workstation",
    "000569": "VMware",
    "525400": "KVM/QEMU",
    "00155d": "Microsoft Hyper-V",
    "fa163e": "OpenStack",
    "00163e": "Xen",
    "bc2411": "Proxmox VE",
    "080027": "VirtualBox",
    "0a0027": "VirtualBox",
}


def virtual_mac_vendor(mac: Any) -> str:
    """识别标准虚拟化平台虚拟网卡 OUI，非虚拟化返回空串。"""
    hex_only = "".join(c for c in str(mac or "").lower() if c in "0123456789abcdef")
    if len(hex_only) < 6:
        return ""
    return _HYPERVISOR_OUIS.get(hex_only[:6], "")


def _netdev_directory(anchor: Any = None) -> tuple[dict[str, tuple[str, int]], dict[str, str]]:
    """缓存设备库的 device_name ↔ (device_ip, device_layer) 映射（TTL 10 分钟）。

    netdev 全表排序键均为 `(collection_time, template_name, device_layer, device_ip, path, key)`，
    不包含 `device_name`。先把设备名解析为 `(device_ip, device_layer)` 再拼入 WHERE 子句，
    能让慢表扩窗查询（±2.5 小时）直接走主键索引剪枝，毫秒级返回。
    当单元测试通过 monkeypatch 替换 `utils.ch2_probe` 时自动旁路，保持测试契约纯净。
    """
    global _NETDEV_DIR_CACHE
    if not config.DEVICE_DB or ch2_probe is not _ORIG_CH2_PROBE:
        return {}, {}
    now_ts = time.time()
    if _NETDEV_DIR_CACHE is not None and (now_ts - _NETDEV_DIR_CACHE[0]) < 600:
        return _NETDEV_DIR_CACHE[1], _NETDEV_DIR_CACHE[2]
    with _NETDEV_DIR_LOCK:
        if _NETDEV_DIR_CACHE is not None and (time.time() - _NETDEV_DIR_CACHE[0]) < 600:
            return _NETDEV_DIR_CACHE[1], _NETDEV_DIR_CACHE[2]
        ref_dt = datetime.now()
        if anchor:
            with contextlib.suppress(Exception):
                cand_dt = parse_ts(anchor)
                if (datetime.now() - cand_dt).days <= 28:
                    ref_dt = cand_dt
        lo = fmt(ref_dt - timedelta(hours=18))
        hi = fmt(ref_dt + timedelta(hours=2))
        rows = ch2_soft(
            f"""SELECT device_name, toString(device_ip), any(device_layer)
                FROM netdev.device_info
                WHERE collection_time BETWEEN '{lo}' AND '{hi}'
                GROUP BY device_name, device_ip
                LIMIT 20000 FORMAT TSV"""
        )
        if not rows and ref_dt != datetime.now():
            now_dt = datetime.now()
            lo2, hi2 = fmt(now_dt - timedelta(hours=18)), fmt(now_dt + timedelta(hours=1))
            rows = ch2_soft(
                f"""SELECT device_name, toString(device_ip), any(device_layer)
                    FROM netdev.device_info
                    WHERE collection_time BETWEEN '{lo2}' AND '{hi2}'
                    GROUP BY device_name, device_ip
                    LIMIT 20000 FORMAT TSV"""
            )
        by_name: dict[str, tuple[str, int]] = {}
        by_ip: dict[str, str] = {}
        for r in rows or []:
            if len(r) >= 3 and r[0] and r[1]:
                dname = r[0].strip()
                dip = r[1].strip()
                try:
                    dlayer = int(r[2])
                except (TypeError, ValueError):
                    dlayer = 0
                by_name[dname] = (dip, dlayer)
                by_ip.setdefault(dip, dname)
        if by_name:
            _NETDEV_DIR_CACHE = (time.time(), by_name, by_ip)
        return by_name, by_ip


def _dev_ip_cond(device: str, anchor: Any = None, include_layer: bool = True) -> str:
    """若已知该设备的 (device_ip, device_layer)，生成对齐 netdev 主键的附加过滤条件。"""
    if not device or ch2_probe is not _ORIG_CH2_PROBE:
        return ""
    by_name, _ = _netdev_directory(anchor)
    hit = by_name.get(device)
    if not hit:
        return ""
    dip, dlayer = hit
    try:
        safe_dip = check_ip(dip)
    except ValueError:
        return ""
    if include_layer and dlayer > 0:
        return f" AND device_layer = {dlayer} AND device_ip = toIPv4('{safe_dip}')"
    return f" AND device_ip = toIPv4('{safe_dip}')"


def _clean_member_port(port: str) -> str:
    """清理 l1_bagg 成员端口名末尾的 LACP 状态标记，如 `XGE2/0/46(R)` -> `XGE2/0/46`。"""
    base = _clean_port(port)
    return re.sub(r"\([A-Za-z0-9,]+\)$", "", base).strip()


def vlan_label(device: str, vlan: Any, at: Any = None) -> str:
    """查询 VLAN 的楼宇/业务语义名称（如 `172` -> `WuZhiLou1`）。无有效名称返回空串。"""
    v = str(vlan or "").strip()
    if not v or not v.isdigit() or not config.DEVICE_DB or ch2_probe is not _ORIG_CH2_PROBE:
        return ""
    try:
        ref = parse_ts(at) if at else datetime.now()
    except Exception:
        ref = datetime.now()
    return memo(
        ("vlan_lbl", device or "*", v, _ts_bucket(ref, 1800)),
        lambda: _vlan_label_uncached(device, v, ref),
    )


def _vlan_label_uncached(device: str, v: str, ref: datetime) -> str:
    lo, hi = fmt(ref - timedelta(hours=3)), fmt(ref + timedelta(hours=3))
    dev_cond = f"device_name = '{_esc(device)}'{_dev_ip_cond(device, ref)}" if device else "device_layer = 1"
    rows = ch2_soft(
        f"""SELECT path, value FROM netdev.vlan_info
            WHERE {dev_cond} AND key = '{_esc(v)}'
              AND path IN ('name', 'description')
              AND collection_time BETWEEN '{lo}' AND '{hi}'
            LIMIT 12 FORMAT TSV"""
    )
    if not rows and device:
        rows = ch2_soft(
            f"""SELECT path, value FROM netdev.vlan_info
                WHERE device_layer = 1 AND key = '{_esc(v)}'
                  AND path IN ('name', 'description')
                  AND collection_time BETWEEN '{lo}' AND '{hi}'
                LIMIT 12 FORMAT TSV"""
        )

    def _useful(val: str) -> bool:
        s = val.strip()
        if not s or s.lower() in ("default", "not configured", "none"):
            return False
        if re.fullmatch(r"vlan\s*0*\d+", s, flags=re.I):
            return False
        return True

    def _pick(rlist: list[list[str]]) -> str:
        for p, val in rlist or []:
            if p == "name" and _useful(val):
                return val.strip()
        for _p, val in rlist or []:
            if _useful(val):
                return val.strip()
        return ""

    chosen = _pick(rows)
    # 接入层交换机常只配默认名 `VLAN 0172`，而核心/汇聚三层网关上配着真实楼宇名 `WuZhiLou1`
    if not chosen and device:
        core_rows = ch2_soft(
            f"""SELECT path, value FROM netdev.vlan_info
                WHERE device_layer IN (1, 2) AND key = '{_esc(v)}'
                  AND path IN ('name', 'description')
                  AND collection_time BETWEEN '{lo}' AND '{hi}'
                LIMIT 25 FORMAT TSV"""
        )
        chosen = _pick(core_rows)
    return chosen


def format_vlan(vlan: Any, name: str = "") -> str:
    v = str(vlan or "").strip()
    if not v:
        return ""
    return f"{v}（{name}）" if name and name not in v else v


def ap_ledger_info(ap_hint: Any) -> dict[str, str] | None:
    """用 `radiusview.apinfos`（及 `netdev.ac_ap_info`）把裸 AP MAC 或 AP 名补全为楼宇/组/IP 台账。"""
    raw = str(ap_hint or "").strip()
    if not raw:
        return None
    return memo(("ap_ledger", raw), lambda: _ap_ledger_info_uncached(raw), copy_result=True)


def _ap_ledger_info_uncached(raw: str) -> dict[str, str] | None:
    ssid = ""
    token = raw
    if ":" in raw and not raw.count(":") >= 5:
        left, right = raw.split(":", 1)
        hex_l = "".join(c for c in left.lower() if c in "0123456789abcdef")
        if len(hex_l) == 12:
            token, ssid = hex_l, right.strip()
    hex_tok = "".join(c for c in token.lower() if c in "0123456789abcdef")
    mac_key = hex_tok if len(hex_tok) == 12 and len(re.sub(r"[:.-]", "", token)) == 12 else ""

    def _q(cur):
        if mac_key:
            cur.execute(
                """SELECT ap_name, ap_group, ip, typ, ac, mac FROM apinfos
                   WHERE deleted_at IS NULL AND mac = %s LIMIT 1""",
                (mac_key,),
            )
        else:
            cur.execute(
                """SELECT ap_name, ap_group, ip, typ, ac, mac FROM apinfos
                   WHERE deleted_at IS NULL AND ap_name = %s LIMIT 1""",
                (token,),
            )
        return cur.fetchone()

    row = maria_soft(_q, default=None)
    out: dict[str, str] | None = None
    if row and row[0]:
        out = {
            "ap_name": str(row[0] or ""),
            "ap_group": str(row[1] or ""),
            "ap_ip": str(row[2] or ""),
            "ap_model": str(row[3] or ""),
            "ac": str(row[4] or ""),
            "ap_mac": str(row[5] or mac_key),
            "ssid": ssid,
        }
    elif not mac_key and config.DEVICE_DB and ch2_probe is _ORIG_CH2_PROBE:
        now_dt = datetime.now()
        lo, hi = fmt(now_dt - timedelta(hours=3)), fmt(now_dt + timedelta(minutes=30))
        ac_rows = ch2_soft(
            f"""SELECT any(device_name), anyIf(value, path='ap_group'), anyIf(value, path='ip_address')
                FROM netdev.ac_ap_info
                WHERE collection_time BETWEEN '{lo}' AND '{hi}' AND key = '{_esc(token)}'
                HAVING count() > 0 FORMAT TSV"""
        )
        if ac_rows and ac_rows[0]:
            r0 = ac_rows[0]
            out = {
                "ap_name": token,
                "ap_group": r0[1] if len(r0) > 1 else "",
                "ap_ip": r0[2] if len(r0) > 2 else "",
                "ap_model": "",
                "ac": r0[0],
                "ap_mac": "",
                "ssid": ssid,
            }
    return out


def enrich_ap_display(ap_raw: Any) -> str:
    """若 AP 字段是 `5866bab34000:eduroam` 这类裸 MAC，翻译为可读 AP 名称与分组。"""
    s = str(ap_raw or "").strip()
    if not s:
        return ""
    info = ap_ledger_info(s)
    if not info or not info.get("ap_name"):
        return s
    parts = [info["ap_name"]]
    if info.get("ap_group") and info["ap_group"] not in info["ap_name"]:
        parts.append(f"组:{info['ap_group']}")
    if info.get("ssid"):
        parts.append(f"SSID:{info['ssid']}")
    return f"{parts[0]}（{' · '.join(parts[1:])}）" if len(parts) > 1 else parts[0]


def wireless_by_mac(mac: Any, at: Any) -> dict[str, Any] | None:
    """按终端 MAC 在 `netdev.ac_client_info` 反查当时的无线 AP、SSID、主机名与关联账号。"""
    if not config.DEVICE_DB or ch2_probe is not _ORIG_CH2_PROBE:
        return None
    md = _mac_dash(str(mac or ""))
    if not md:
        return None
    mp = md.replace("-", "")
    try:
        ref = parse_ts(at)
    except Exception:
        return None
    lo, hi = fmt(ref - timedelta(minutes=45)), fmt(ref + timedelta(minutes=45))
    rows = ch2_soft(
        f"""SELECT any(device_name) AS ac_dev,
                   anyIf(value, path='ap_name') AS ap,
                   anyIf(value, path='ssid') AS ssid,
                   anyIf(value, path='hostname') AS hname,
                   anyIf(value, path='user_name') AS uname,
                   anyIf(value, path='ip_address') AS uip,
                   anyIf(value, path='vlan') AS uvlan
            FROM netdev.ac_client_info
            WHERE collection_time BETWEEN '{lo}' AND '{hi}'
              AND key IN ('{md}', '{mp}')
            GROUP BY device_ip, key
            LIMIT 3 FORMAT TSV"""
    )
    if not rows or not rows[0]:
        return None
    r0 = rows[0]
    ap_name = (r0[1] if len(r0) > 1 else "").strip()
    ssid = (r0[2] if len(r0) > 2 else "").strip()
    hname = (r0[3] if len(r0) > 3 else "").strip()
    uname = (r0[4] if len(r0) > 4 else "").strip()
    if not ap_name and not ssid and not hname:
        return None
    ap_led = ap_ledger_info(ap_name) if ap_name else None
    return {
        "ac": (r0[0] or "").strip(),
        "ap_name": ap_name,
        "ap_display": enrich_ap_display(f"{ap_name}:{ssid}" if ssid and ap_name else ap_name),
        "ap_group": (ap_led or {}).get("ap_group", ""),
        "ap_ip": (ap_led or {}).get("ap_ip", ""),
        "ssid": ssid,
        "hostname": hname,
        "username": uname,
        "ip": (r0[5] if len(r0) > 5 else "").strip(),
        "vlan": (r0[6] if len(r0) > 6 else "").strip(),
    }


def ipv6_by_mac_or_ip(ip: str, mac: str, at: Any) -> list[dict[str, str]]:
    """双栈终端佐证：从 `host_statuses` 与 `netdev.ipv6_nd_table` 提取关联 IPv6 地址与 VLAN。"""
    out: list[dict[str, str]] = []
    seen_v6: set[str] = set()
    hex_mac = "".join(c for c in str(mac or "").lower() if c in "0123456789abcdef")
    try:
        ref = parse_ts(at) if at else None
    except Exception:
        ref = None

    if ip or len(hex_mac) == 12:
        def _q(cur):
            if ip and ref:
                ats = fmt(ref)
                cur.execute(
                    """SELECT ipv6, port FROM host_statuses
                       WHERE deleted_at IS NULL AND ipv4 = %s
                         AND ipv6 IS NOT NULL AND ipv6 != ''
                         AND start_time <= %s AND last_time >= %s
                       ORDER BY last_time DESC LIMIT 3""",
                    (ip, ats, ats),
                )
                r = cur.fetchall()
                if r:
                    return r
            if len(hex_mac) == 12:
                cur.execute(
                    """SELECT ipv6, port FROM host_statuses
                       WHERE deleted_at IS NULL AND mac = %s
                         AND ipv6 IS NOT NULL AND ipv6 != ''
                       ORDER BY last_time DESC LIMIT 3""",
                    (hex_mac,),
                )
                return cur.fetchall()
            return []

        for v6, port_info in (maria_soft(_q, default=[]) or []):
            v6s = str(v6 or "").strip()
            if v6s and v6s not in seen_v6:
                seen_v6.add(v6s)
                out.append({"ipv6": v6s, "detail": str(port_info or "").strip(), "source": "host_statuses"})

    if len(hex_mac) == 12 and ref and config.DEVICE_DB and ch2_probe is _ORIG_CH2_PROBE:
        md = _mac_dash(hex_mac)
        lo, hi = fmt(ref - timedelta(hours=3)), fmt(ref + timedelta(hours=3))
        nd_rows = ch2_soft(
            f"""SELECT DISTINCT device_name, key FROM netdev.ipv6_nd_table
                WHERE collection_time BETWEEN '{lo}' AND '{hi}'
                  AND path = 'mac' AND lower(value) = '{md}'
                LIMIT 5 FORMAT TSV"""
        )
        for r in nd_rows or []:
            if len(r) >= 2 and r[1] and r[1] not in seen_v6:
                seen_v6.add(r[1])
                out.append({"ipv6": r[1], "detail": f"ND@{r[0]}", "source": "ipv6_nd_table"})
    return out


def route_trace(ip: str, at: Any) -> dict[str, Any] | None:
    """当 ARP 表前后 24h 均无记录时，查核心层 `netdev.routing_table` 做最长前缀匹配（LPM）定位路由归属。"""
    if not config.DEVICE_DB or ch2_probe is not _ORIG_CH2_PROBE:
        return None
    try:
        safe_ip = check_ip(ip)
        ip_obj = ipaddress.IPv4Address(safe_ip)
        ref = parse_ts(at)
    except Exception:
        return None

    # 枚举该 IP 从 /32 到 /16 的全部 17 个精确候选网段，直接命中 ClickHouse key 索引，杜绝同 /16 大量 /32 主机路由挤爆 LIMIT
    cand_cidrs = [
        str(ipaddress.IPv4Network(f"{safe_ip}/{plen}", strict=False))
        for plen in range(32, 15, -1)
    ]
    cidr_in = ",".join(f"'{c}'" for c in cand_cidrs)
    rows: list[list[str]] = []
    for hrs in (2, 8, 24):
        lo, hi = fmt(ref - timedelta(hours=hrs)), fmt(ref + timedelta(hours=hrs))
        rows = ch2_soft(
            f"""SELECT device_name,
                       key,
                       anyLastIf(value, path = 'protocol') AS proto,
                       anyLastIf(value, path = 'interface') AS iface,
                       anyLastIf(value, path = 'next_hop') AS nh,
                       anyLastIf(value, path = 'cost') AS cost
                FROM netdev.routing_table
                WHERE collection_time BETWEEN '{lo}' AND '{hi}'
                  AND device_layer = 1
                  AND key IN ({cidr_in})
                GROUP BY device_name, key
                LIMIT 300 FORMAT TSV"""
        )
        if rows:
            break
    if not rows:
        return None

    matches: list[tuple[int, int, str, str, dict[str, str]]] = []
    for r in rows:
        if len(r) < 6:
            continue
        dev_name, cidr_str, proto, iface_v, nh_v, cost_v = (
            r[0].strip(), r[1].strip(), r[2].strip(), r[3].strip(), r[4].strip(), r[5].strip()
        )
        try:
            net = ipaddress.IPv4Network(cidr_str, strict=False)
        except ValueError:
            continue
        if ip_obj not in net or net.prefixlen < 16:
            continue
        attrs = {
            "cidr": cidr_str,
            "protocol": proto,
            "interface": iface_v,
            "next_hop": nh_v,
            "cost": cost_v,
        }
        proto_rank = 0 if proto.lower() in ("direct", "connected") else 1
        try:
            cost = int(cost_v or 0)
        except ValueError:
            cost = 0
        matches.append((-net.prefixlen, proto_rank, cost, dev_name, attrs))

    if not matches:
        return None
    matches.sort(key=lambda x: (x[0], x[1], x[2], x[3]))
    _neg_plen, _pr, _cost, best_dev, best = matches[0]
    iface = best.get("interface", "")
    next_hop = best.get("next_hop", "")
    proto = best.get("protocol", "")
    vlan_id = ""
    m_v = re.match(r"^Vlan(?:if)?(\d+)$", iface, flags=re.I)
    if m_v:
        vlan_id = m_v.group(1)
    v_name = vlan_label(best_dev, vlan_id, ref) if vlan_id else ""

    nh_arp_port = ""
    nh_arp_mac = ""
    nh_bagg_desc = ""
    nh_ledger = None
    if next_hop and next_hop not in ("0.0.0.0", "127.0.0.1", safe_ip):
        with contextlib.suppress(ValueError):
            safe_nh = check_ip(next_hop)
            nh_ledger = device_ledger(safe_nh)
            alo, ahi = fmt(ref - timedelta(hours=4)), fmt(ref + timedelta(hours=4))
            nh_rows = ch2_soft(
                f"""SELECT path, anyLast(value) FROM netdev.arp_table
                    WHERE collection_time BETWEEN '{alo}' AND '{ahi}'
                      AND device_name = '{_esc(best_dev)}'{_dev_ip_cond(best_dev, ref)}
                      AND key = '{safe_nh}' AND path IN ('interface', 'mac')
                    GROUP BY path FORMAT TSV"""
            )
            nh_map = {x[0]: x[1].strip() for x in (nh_rows or []) if len(x) >= 2}
            nh_arp_port = nh_map.get("interface", "")
            nh_arp_mac = nh_map.get("mac", "")
            if nh_arp_port:
                _p, d_txt = _desc_peer(best_dev, nh_arp_port, alo, ahi)
                if not d_txt and _is_aggregate_port(nh_arp_port):
                    for mp in _bagg_members(best_dev, nh_arp_port, alo, ahi)[:3]:
                        _p2, d2 = _desc_peer(best_dev, mp, alo, ahi)
                        if d2:
                            d_txt = f"{mp}: {d2}"
                            break
                nh_bagg_desc = d_txt

    return {
        "router": best_dev,
        "matched_cidr": best["cidr"],
        "protocol": proto,
        "interface": iface,
        "vlan": vlan_id,
        "vlan_name": v_name,
        "next_hop": next_hop,
        "next_hop_port": nh_arp_port,
        "next_hop_mac": nh_arp_mac,
        "next_hop_desc": nh_bagg_desc,
        "next_hop_ledger": nh_ledger,
    }


def _mac_dash(mac: str) -> str:
    """把各种写法的 MAC 统一成设备库的 4-4-4 形式：ec3a56048b7c → ec3a-5604-8b7c。"""
    hex_only = "".join(c for c in str(mac or "").lower() if c in "0123456789abcdef")
    if len(hex_only) != 12:
        return ""
    return f"{hex_only[0:4]}-{hex_only[4:8]}-{hex_only[8:12]}"


def _clean_port(port: str) -> str:
    """去掉设备库端口名后面的状态后缀。

    华为/华三把 `GigabitEthernet1/0/52     AGING`、`HGE0/0/25                Y`
    这种带老化和标志位的写法原样存进来。不清掉，按端口名回查就永远对不上，
    表现为"这个口没有 MAC"——其实是名字不相等。
    """
    text = str(port or "").strip()
    if not text:
        return ""
    # 对齐用的连续空格之后是状态flag，第一个多空格之前才是端口名
    for sep in ("  ", "\t"):
        if sep in text:
            text = text.split(sep, 1)[0]
    parts = text.split()
    while len(parts) > 1 and parts[-1].isupper() and len(parts[-1]) <= 6:
        parts.pop()
    return parts[0] if parts else ""


def _port_role(device: str, port: str) -> str:
    """粗判端口角色：上联/聚合口不能当作"这台机器接在哪"。

    交换机上看到的端口分两类：面向终端的接入口，和面向其它交换机的上联/聚合口。
    MAC 表里两者都会出现，把上联口当成接入口会把位置报到核心机房去。
    """
    p = (port or "").upper()
    if any(k in p for k in ("BAGG", "ETH-TRUNK", "PORT-CHANNEL", "ETH-TRUNK", "AGG")):
        return "聚合"
    if p.startswith(("XGE", "XGIGABITETHERNET", "TE", "FORTYGIGE", "HUNDREDGIGE", "FO", "40GE", "100GE")):
        return "上联"
    if (device or "").upper().startswith("CORE"):
        return "核心"
    return "接入"


def device_trace(ip: str, t0: Any, t1: Any) -> dict[str, Any]:
    """把 IP 追到交换机端口：ARP 表拿 MAC，MAC 表拿端口和 VLAN（按 10 分钟时间桶做批内缓存与并发合并）。"""
    if not config.DEVICE_DB:
        return {
            "ip": ip, "mac": "", "arp_on": "", "candidates": [],
            "access": None, "vlan": "", "vlan_name": "", "error": "设备库未启用",
            "arp_window": "", "location": "", "confidence": "",
            "verdict": "unknown", "port_kind": "", "vm_vendor": "",
            "wireless": None, "poe": None, "route": None, "ipv6": [], "note": "",
        }
    try:
        safe_ip = check_ip(ip)
    except ValueError as exc:
        return {
            "ip": ip, "mac": "", "arp_on": "", "candidates": [],
            "access": None, "vlan": "", "vlan_name": "", "error": str(exc),
            "arp_window": "", "location": "", "confidence": "",
            "verdict": "unknown", "port_kind": "", "vm_vendor": "",
            "wireless": None, "poe": None, "route": None, "ipv6": [], "note": "",
        }
    b0, b1 = _ts_bucket(t0, 600), _ts_bucket(t1, 600)
    return memo(
        ("device_trace", safe_ip, b0, b1),
        lambda: _device_trace_uncached(ip, safe_ip, t0, t1),
        cache_predicate=lambda r: isinstance(r, dict) and not r.get("query_failed"),
        copy_result=True,
    )


def _device_trace_uncached(ip: str, safe_ip: str, t0: Any, t1: Any) -> dict[str, Any]:
    result: dict[str, Any] = {"ip": ip, "mac": "", "arp_on": "", "candidates": [],
                              "access": None, "vlan": "", "vlan_name": "", "error": "",
                              "arp_window": "", "location": "", "confidence": "",
                              "verdict": "unknown", "port_kind": "", "vm_vendor": "",
                              "wireless": None, "poe": None, "route": None, "ipv6": [],
                              "note": ""}

    a, b = fmt(parse_ts(t0)), fmt(parse_ts(t1))
    # 服务器不一定在告警那 12 小时里冒过 ARP（很多机器只在被访问时才更新）。
    # 先用告警窗口，查不到就把窗口放到前后各 24 小时再试一次。
    mid = parse_ts(t0) + (parse_ts(t1) - parse_ts(t0)) / 2
    windows = [(a, b), (fmt(mid - timedelta(hours=24)), fmt(mid + timedelta(hours=24)))]
    arp: list[list[str]] = []
    arp_meta: dict[str, str] = {}
    failed = ""
    for wa, wb in windows:
        # 一次把 mac / vlan / interface 三条都取回来，并严格绑定同一台 L3 设备与最新采集批次，
        # 避免多台网关同时有 ARP 时把 A 设备的名字和 B 设备的端口拼到一起。
        rows, err = ch2_probe(
            f"""SELECT device_name, path, value, collection_time FROM netdev.arp_table
                WHERE path IN ('mac', 'vlan', 'interface') AND key = '{safe_ip}'
                  AND collection_time BETWEEN '{wa}' AND '{wb}'
                ORDER BY collection_time DESC LIMIT 36 FORMAT TSV"""
        )
        if err:
            failed = err
            break
        rows = rows or []
        per_dev: dict[str, dict[str, str]] = {}
        dev_order: list[str] = []
        for r in rows:
            if len(r) < 4:
                continue
            dname, p_name, p_val, c_ts = r[0].strip(), r[1].strip(), r[2].strip(), r[3].strip()
            slot = per_dev.get(dname)
            if slot is None:
                slot = {"_ts": c_ts}
                per_dev[dname] = slot
                dev_order.append(dname)
            # rows 按时间倒序：每个字段只取最新那一条，不被旧行覆盖
            if p_name not in slot and p_val:
                slot[p_name] = p_val
                if p_name == "mac":
                    slot["_mac_ts"] = c_ts
        with_mac = [d for d in dev_order if per_dev[d].get("mac")]
        if with_mac:
            # 优先选带明确出接口（interface）的 L3 设备作为逐跳起点
            chosen_dev = next((d for d in with_mac if per_dev[d].get("interface")), with_mac[0])
            chosen = per_dev[chosen_dev]
            arp = [[chosen_dev, chosen["mac"]]]
            arp_meta = chosen
            result["arp_time"] = chosen["_ts"]
            result["mac_observed_at"] = chosen["_mac_ts"]
            result["arp_window"] = f"{wa} ~ {wb}"
            break
    if failed:
        # 设备库连不上/超时：这不是"查无此记录"，报告里必须说清楚，
        # 否则读者看到"MAC 未查到"会以为这台机器真的没有 MAC。
        result["query_failed"] = True
        result["error"] = f"设备库查询失败（{failed}）——不是「没有记录」"
        record_error("device", "device_trace.arp", failed)
        return result
    if not arp:
        # 第一步 ARP 未命中时，继续查核心三层路由表（最长前缀匹配），区分「路由指向未采 ARP 子网」与「全网无此路由」
        rt = route_trace(safe_ip, mid)
        if rt:
            result["route"] = rt
            result["verdict"] = "routed"
            result["port_kind"] = "l3_routed_boundary"
            result["vlan"] = rt.get("vlan") or ""
            result["vlan_name"] = rt.get("vlan_name") or ""
            v_disp = format_vlan(rt.get("vlan"), rt.get("vlan_name") or "")
            nh = rt.get("next_hop") or ""
            nh_tail = f" → 下一跳 `{nh}`" if nh and nh != "0.0.0.0" else "（直连子网）"
            if rt.get("next_hop_port"):
                nh_tail += f"（出接口 `{rt['next_hop_port']}`"
                if rt.get("next_hop_desc"):
                    nh_tail += f"，描述 `{rt['next_hop_desc']}`"
                nh_tail += "）"
            result["location"] = (
                f"三层路由边界：`{rt['router']}` 路由 `{rt['matched_cidr']}`"
                + (f"（接口 {rt['interface']} / VLAN {v_disp}）" if v_disp else f"（接口 {rt['interface']}）" if rt.get("interface") else "")
                + nh_tail
            )
            result["confidence"] = "中（三层路由边界已锁定，末梢子网未纳入 ARP 采集）"
            led_txt = ledger_clause(rt.get("next_hop_ledger")) if nh and nh != "0.0.0.0" else ""
            result["note"] = (
                f"交换机 ARP 表无 `{safe_ip}` 记录，但核心路由表命中 `{rt['matched_cidr']}`（协议 `{rt.get('protocol') or '?'}`）："
                f"流量由 `{rt['router']}` 经 `{rt.get('interface') or '?'}` 转往下一跳 `{nh or '直连'}`"
                + (f"；下一跳状态：{led_txt}" if led_txt else "")
            )
            result["error"] = ""
            return result
        result["error"] = "ARP 表与核心路由表均未查到该地址（前后 24 小时无记录，可能未启用或不在纳管范围）"
        return result

    result["arp_on"] = arp[0][0]
    result["mac"] = arp[0][1]
    result["vm_vendor"] = virtual_mac_vendor(result["mac"])
    result["arp_port"] = _clean_port(arp_meta.get("interface", ""))
    result["arp_vlan"] = arp_meta.get("vlan", "")

    mac_dash = _mac_dash(result["mac"])
    if not mac_dash:
        result["error"] = f"MAC 格式无法识别：{result['mac']}"
        return result

    # MAC 表一天有几十亿行，按告警窗口整段扫必然超时（90 秒）。改成围着 ARP
    # 采集时刻取前后 30 分钟：同一轮采集里各设备的表最接近，也不会超时。
    try:
        at = parse_ts(result.get("arp_time") or fmt(parse_ts(t0)))
    except Exception:
        at = parse_ts(t0)
    wa2, wb2 = fmt(at - timedelta(minutes=30)), fmt(at + timedelta(minutes=30))
    # 慢表（vlan_info / lldp_neighbors / l1_bagg 实测 90 分钟一轮）使用 ±150 分钟窗口，避免跨批次假阴性
    swa, swb = fmt(at - timedelta(minutes=150)), fmt(at + timedelta(minutes=150))
    result["mac_window"] = f"{wa2} ~ {wb2}"

    rows, mac_err = ch2_probe(
        f"""SELECT device_name, path, splitByWhitespace(value)[1] FROM netdev.mac_table
            WHERE key = '{mac_dash}' AND path IN ('interface', 'vlan')
              AND collection_time BETWEEN '{wa2}' AND '{wb2}'
            GROUP BY device_name, path, 3 FORMAT TSV"""
    )
    if mac_err:
        result["query_failed"] = True
        result["error"] = f"设备库查询失败（{mac_err}）——不是「没有记录」"
        record_error("device", "device_trace.mac", mac_err)
        return result
    rows = rows or []
    by_device: dict[str, dict[str, str]] = {}
    for row in rows:
        if len(row) < 3:
            continue
        dev, path, value = row[0], row[1], row[2]
        slot = by_device.setdefault(dev, {})
        slot[path] = value.strip()

    for dev, info in by_device.items():
        port = _clean_port(info.get("interface", ""))
        if not port:
            continue
        result["candidates"].append({
            "device": dev,
            "port": port,
            "vlan": info.get("vlan", ""),
            "role": _port_role(dev, port),
            "macs": -1,
        })
    order = {"接入": 0, "上联": 1, "聚合": 2, "核心": 3}
    result["candidates"].sort(key=lambda c: (order.get(c["role"], 9), c["device"]))
    if result["candidates"]:
        result["vlan"] = result["candidates"][0]["vlan"] or result["arp_vlan"]
    else:
        result["vlan"] = result["arp_vlan"]

    # 批量统计前 20 台候选交换机端口上的 MAC 数（消除原先 [:6] 截断漏掉排在后面的接入层交换机）
    fanout = _port_fanout_at(result["candidates"][:20], wa2, wb2)
    for cand in result["candidates"]:
        key = (cand["device"], cand["port"])
        if key in fanout:
            cand["macs"] = fanout[key]

    # 自顶向下逐跳：从 L3 设备报的那个口往下走（支持 l1_bagg 聚合口成员穿透与 90m 慢表窗口对齐）
    if result.get("arp_port") and result.get("arp_on"):
        wa, wb = fmt(at - timedelta(minutes=30)), fmt(at + timedelta(minutes=30))
        result["descend_window"] = f"{wa} ~ {wb}"
        result["descend_start"] = f"{result['arp_on']} / {result['arp_port']}"
        result["descend"] = l2_descend(
            result["arp_on"], result["arp_port"],
            mac_dash, wa, wb,
            want_vlan=result.get("arp_vlan", ""),
            slow_wa=swa, slow_wb=swb,
        )

    # 无线侧与双栈辅助交叉核验：按终端 MAC 查当时是否挂在无线控制器 AP 下，并补充 IPv6 ND 佐证
    wl_hit = wireless_by_mac(mac_dash, at)
    if wl_hit:
        result["wireless"] = wl_hit
    result["ipv6"] = ipv6_by_mac_or_ip(safe_ip, mac_dash, at)

    # 若 l2_descend 已经成功追到终端接入口（access），必须优先采信并回写顶层结论！
    hops = result.get("descend") or []
    last_hop = hops[-1] if hops else None
    descend_access = None
    if last_hop and last_hop.get("verdict") == "access":
        descend_access = {
            "device": last_hop["device"],
            "port": last_hop["port"],
            "vlan": result.get("vlan") or result.get("arp_vlan") or "",
            "role": _port_role(last_hop["device"], last_hop["port"]),
            "macs": int(last_hop.get("macs") or 1),
        }

    direct = [c for c in result["candidates"] if 1 <= c["macs"] <= 8 and not _is_aggregate_port(c["port"])]
    if direct:
        direct.sort(key=lambda c: (order.get(c["role"], 9), c["macs"], c["device"]))
    trunk = [c for c in result["candidates"] if c["macs"] > 8 or (1 <= c["macs"] <= 8 and _is_aggregate_port(c["port"]))]

    if descend_access:
        result["verdict"] = "direct"
        result["port_kind"] = "access"
        result["access"] = descend_access
        result["note"] = (
            f"逐跳定位接入口：{descend_access['device']} {descend_access['port']}"
            f"（该端口只挂 {descend_access['macs']} 个 MAC）"
        )
    elif direct:
        result["verdict"] = "direct"
        result["port_kind"] = "access"
        result["access"] = direct[0]
        result["note"] = f"接入口：{direct[0]['device']} {direct[0]['port']}（该端口只挂 {direct[0]['macs']} 个 MAC）"
    elif wl_hit and wl_hit.get("ap_name"):
        result["verdict"] = "wireless_ap"
        result["port_kind"] = "wireless_ap"
        if trunk:
            trunk.sort(key=lambda c: c["macs"])
            result["access"] = trunk[0]
        result["note"] = (
            f"无线接入终端：关联 AP `{wl_hit['ap_display']}`"
            + (f"（控制器 `{wl_hit['ac']}`）" if wl_hit.get("ac") else "")
            + (f"，主机名 `{wl_hit['hostname']}`" if wl_hit.get("hostname") else "")
        )
    elif trunk:
        trunk.sort(key=lambda c: (0 if not _is_aggregate_port(c["port"]) else 1, c["macs"]))
        t = trunk[0]
        # 若 l2_descend 走到了更下游且扇出更收敛的末梢端口（open 且非未入库交换机 IP），优先取更收敛的那一跳
        if last_hop and last_hop.get("verdict") == "open" and not str(last_hop.get("peer") or "").startswith("IP:"):
            if isinstance(last_hop.get("macs"), int) and 0 < last_hop["macs"] <= t["macs"]:
                if not _is_aggregate_port(last_hop["port"]):
                    t = {
                        "device": last_hop["device"],
                        "port": last_hop["port"],
                        "vlan": result.get("vlan") or result.get("arp_vlan") or "",
                        "role": _port_role(last_hop["device"], last_hop["port"]),
                        "macs": last_hop["macs"],
                    }
        result["access"] = t
        # 检查末梢多 MAC 端口是否实为「虚拟化宿主机物理直连口」或「PoE 供电 AP/终端口」
        poe = poe_port_info(t["device"], t["port"], swa, swb)
        if poe:
            result["poe"] = poe
        no_downstream_sw = False
        port_raw_desc = ""
        if not _is_aggregate_port(t["port"]):
            p_desc, port_raw_desc = _desc_peer(t["device"], t["port"], swa, swb)
            p_lldp = _lldp_peer(t["device"], t["port"], swa, swb) if (not p_desc or p_desc.startswith("IP:")) else ""
            if not p_desc and not p_lldp:
                no_downstream_sw = True
            elif p_desc.startswith("IP:") and not p_lldp:
                # 机房 ToR 交换机常在端口描述中登记宿主机机柜/管理 IP 与网卡名（如 D03-3/4U-Lenov-10.38.95.52-vmnic0）
                p_led = device_ledger(p_desc[3:])
                is_srv_desc = bool(re.search(
                    r"(?:vmnic|esxi|pve|kvm|hyper|xen|bond\d|eno\d|ens\d|\b\d+/*\d*u[-_]|lenov|dell|inspur|server)",
                    port_raw_desc,
                    re.IGNORECASE,
                ))
                if is_srv_desc and not (p_led and p_led.get("found")):
                    no_downstream_sw = True

        if result["vm_vendor"] and no_downstream_sw:
            result["verdict"] = "hypervisor"
            result["port_kind"] = "hypervisor_trunk"
            desc_hint = f"，端口描述 `{port_raw_desc}`" if port_raw_desc else ""
            result["note"] = (
                f"虚拟化宿主机直连口：{t['device']} {t['port']}{desc_hint}（MAC 属 {result['vm_vendor']} 虚拟网卡 OUI，"
                f"同口承载 {t['macs']} 个 MAC 且无下游纳管交换机，需在对应虚拟化平台按 MAC/IP 定位具体虚机）"
            )
        else:
            result["verdict"] = "trunk"
            result["port_kind"] = "poe_uplink" if poe else "trunk"
            poe_hint = f"（该口 PoE 供电开启：{poe}，疑似挂载无线 AP 或安防设备）" if poe else ""
            result["note"] = (
                f"{len(trunk)} 个候选端口均挂有较多 MAC，属上联或共享承载口；"
                f"最接近的是 {t['device']} {t['port']}（{t['macs']} 个 MAC）{poe_hint}"
            )
    else:
        result["verdict"] = "unknown"
        result["note"] = "没有拿到端口上的 MAC 数量，无法判断是接入口还是上联口"

    # 补充 VLAN 楼宇/业务语义名称（如 VLAN 172 -> WuZhiLou1）
    eff_vlan = ((result.get("access") or {}).get("vlan") or result.get("vlan") or result.get("arp_vlan") or "").strip()
    eff_dev = ((result.get("access") or {}).get("device") or result.get("arp_on") or "").strip()
    if eff_vlan:
        result["vlan"] = eff_vlan
        result["vlan_name"] = vlan_label(eff_dev, eff_vlan, at)
    vlan_disp = format_vlan(eff_vlan, result["vlan_name"]) or "?"

    if result["verdict"] == "direct" and result["access"]:
        acc = result["access"]
        result["location"] = f"{acc['device']} / {acc['port']}（VLAN {vlan_disp}）"
        suspicious = (
            (acc.get("role") in ("上联", "聚合", "核心") or "Core" in acc["device"])
            and not descend_access
        )
        if suspicious:
            result["confidence"] = "低（该端口是上联/核心口，不像终端独占）"
        elif acc["macs"] <= 3:
            result["confidence"] = "高（独占接入口）"
        else:
            result["confidence"] = "中（接入口，同口还有其它设备）"
    elif result["verdict"] == "wireless_ap" and wl_hit:
        result["location"] = f"无线 AP {wl_hit['ap_display']}" + (f"（VLAN {vlan_disp}）" if eff_vlan else "")
        result["confidence"] = "高（无线控制器实时关联 AP）"
    elif result["verdict"] == "hypervisor" and result["access"]:
        acc = result["access"]
        result["location"] = (
            f"{acc['device']} / {acc['port']}（{result['vm_vendor']} 宿主机口，VLAN {vlan_disp}）"
        )
        result["confidence"] = "中高（物理宿主机端口已锁定，虚机实例需查虚拟化平台）"
    elif result["verdict"] == "trunk" and result["access"]:
        acc = result["access"]
        result["location"] = f"VLAN {vlan_disp} 范围内，最接近 {acc['device']} / {acc['port']}"
        result["confidence"] = "低（只能定位到二层域，不能定位到端口）"
    else:
        result["confidence"] = "无（未拿到端口信息）"
    return result


def _esc(value: Any) -> str:
    """把值塞进 ClickHouse 单引号字符串前先去掉引号，避免拼串被截断。"""
    return str(value or "").replace("'", "").replace("\\", "")


def _bagg_members(device: str, port: str, wa: str, wb: str) -> list[str]:
    """从 `netdev.l1_bagg` 取出逻辑聚合口（BAGG / Eth-Trunk）绑定的物理成员口列表。"""
    if not _is_aggregate_port(port):
        return []

    def _load() -> list[str] | None:
        ip_cond = _dev_ip_cond(device, wa, include_layer=False)
        rows, err = ch2_probe(
            f"""SELECT DISTINCT value FROM netdev.l1_bagg
                WHERE device_name = '{_esc(device)}'{ip_cond}
                  AND key = '{_esc(port)}' AND path = 'member'
                  AND collection_time BETWEEN '{wa}' AND '{wb}'
                LIMIT 16 FORMAT TSV"""
        )
        if err:
            return None
        if not rows:
            return []
        out: list[str] = []
        for r in rows:
            if r and r[0]:
                mp = _clean_member_port(r[0])
                if mp and mp not in out:
                    out.append(mp)
        return out

    got = memo(("bagg", device, port, _ts_bucket(wa, 900), _ts_bucket(wb, 900)), _load, cache_none=False, copy_result=True)
    return got or []


def poe_port_info(device: str, port: str, wa: str, wb: str) -> str:
    """检查该物理端口是否正在通过 PoE 对外供电（如挂载无线 AP / 安防摄像头）。"""
    if not device or not port or _is_aggregate_port(port) or ch2_probe is not _ORIG_CH2_PROBE:
        return ""

    def _load() -> str:
        ip_cond = _dev_ip_cond(device, wa)
        rows = ch2_soft(
            f"""SELECT path, anyLast(value) FROM netdev.poe_status
                WHERE collection_time BETWEEN '{wa}' AND '{wb}'
                  AND device_name = '{_esc(device)}'{ip_cond}
                  AND key = '{_esc(port)}'
                GROUP BY path LIMIT 10 FORMAT TSV"""
        )
        if not rows:
            return ""
        kv = {r[0].strip().lower(): r[1].strip() for r in rows if len(r) >= 2}
        power = kv.get("power") or kv.get("current_power") or kv.get("poe_power") or ""
        state = (kv.get("poe_status") or kv.get("status") or kv.get("poe_enabled") or "").lower()
        try:
            if power and float(power) > 0:
                return f"功率 {power}"
        except ValueError:
            pass
        if state in ("delivering", "power-on", "supplying", "feeding"):
            return f"供电中({state})"
        return ""

    return memo(("poe", device, port, _ts_bucket(wa, 900), _ts_bucket(wb, 900)), _load)


def _stp_blocking_ports(device: str, ports: list[str], wa: str, wb: str) -> set[str]:
    """查询指定端口列表中处于 STP 阻塞（DISCARDING / BLOCKING / ALTERNATE）的端口，防止往冗余阻塞链路误跳。"""
    if len(ports) <= 1:
        return set()
    norm_p = tuple(sorted(ports[:12]))

    def _load() -> set[str] | None:
        ip_cond = _dev_ip_cond(device, wa)
        plist = ",".join(f"'{_esc(p)}'" for p in norm_p)
        rows, err = ch2_probe(
            f"""SELECT key, path, value FROM netdev.stp_status
                WHERE collection_time BETWEEN '{wa}' AND '{wb}'
                  AND device_name = '{_esc(device)}'{ip_cond}
                  AND key IN ({plist}) AND path IN ('stp_state', 'role')
                LIMIT 40 FORMAT TSV"""
        )
        if err:
            return None
        if not rows:
            return set()
        blocked: set[str] = set()
        for r in rows:
            if len(r) >= 3:
                val = r[2].strip().upper()
                if val in ("DISCARDING", "BLOCKING", "ALTERNATE", "BACKUP"):
                    blocked.add(r[0].strip())
        return blocked

    got = memo(("stp_blk", device, norm_p, _ts_bucket(wa, 900), _ts_bucket(wb, 900)), _load, cache_none=False, copy_result=True)
    return got or set()


def _desc_peer(device: str, port: str, wa: str, wb: str) -> tuple[str, str]:
    """端口描述里写的对端：返回 (对端设备名, 原始描述)，按 15 分钟拓扑桶缓存。"""
    return memo(
        ("desc_peer", device, port, _ts_bucket(wa, 900), _ts_bucket(wb, 900)),
        lambda: _desc_peer_uncached(device, port, wa, wb),
    )


def _desc_peer_uncached(device: str, port: str, wa: str, wb: str) -> tuple[str, str]:
    ip_cond = _dev_ip_cond(device, wa)
    rows, _ = ch2_probe(
        f"""SELECT value FROM netdev.device_interfaces
            WHERE device_name = '{_esc(device)}'{ip_cond} AND key = '{_esc(port)}'
              AND path = 'description' AND collection_time BETWEEN '{wa}' AND '{wb}'
            LIMIT 1 FORMAT TSV"""
    )
    desc = (rows[0][0].strip() if rows else "")
    if not desc:
        return "", ""
    m = re.search(r"(?<!\d)(\d{1,3}(?:\.\d{1,3}){3})(?!\d)", desc)
    if m:
        cand_ip = m.group(1)
        parts_ip = [int(p) for p in cand_ip.split(".")]
        if all(0 <= p <= 255 for p in parts_ip):
            _, by_ip = _netdev_directory(wa)
            if cand_ip in by_ip:
                return by_ip[cand_ip], desc
            rows2, _ = ch2_probe(
                f"""SELECT device_name FROM netdev.device_info
                    WHERE device_ip = '{cand_ip}' LIMIT 1 FORMAT TSV"""
            )
            if rows2 and rows2[0] and rows2[0][0].strip():
                return rows2[0][0].strip(), desc
            return f"IP:{cand_ip}", desc
    by_name, by_ip = _netdev_directory(wa)
    if desc in by_name:
        return desc, desc
    rows3, _ = ch2_probe(
        f"""SELECT device_name FROM netdev.device_info
            WHERE device_name = '{_esc(desc)}' LIMIT 1 FORMAT TSV"""
    )
    if rows3 and rows3[0] and rows3[0][0].strip():
        return rows3[0][0].strip(), desc

    # 提取两段式 IP 尾缀（兼容末尾或后接对端端口号如 `-96.161-XG1/0/1`）
    tail = re.search(r"[-_](\d{1,3}\.\d{1,3})(?:$|[-_][A-Za-z])", desc)
    if tail:
        suffix = tail.group(1)
        rows4, _ = ch2_probe(
            f"""SELECT device_name FROM netdev.device_info
                WHERE device_name LIKE '%{suffix}'
                GROUP BY device_name LIMIT 3 FORMAT TSV"""
        )
        names = {r[0].strip() for r in (rows4 or []) if r and r[0].strip()}
        if len(names) == 1:
            return names.pop(), desc
        if not names:
            # 兼容 `h3c-202-38-96-171` 这类连字符命名或 `device_ip` 后缀唯一匹配
            suffix_dash = suffix.replace(".", "-")
            rows5, _ = ch2_probe(
                f"""SELECT device_name FROM netdev.device_info
                    WHERE device_name LIKE '%{suffix_dash}'
                    GROUP BY device_name LIMIT 3 FORMAT TSV"""
            )
            names_dash = {r[0].strip() for r in (rows5 or []) if r and r[0].strip()}
            if len(names_dash) == 1:
                return names_dash.pop(), desc
            if not names_dash and by_ip:
                ip_hits = {dname for dip, dname in by_ip.items() if dip.endswith("." + suffix)}
                if len(ip_hits) == 1:
                    return ip_hits.pop(), desc
            elif not names_dash:
                oct2 = [int(x) for x in suffix.split(".")]
                if all(0 <= x <= 255 for x in oct2):
                    rows6, _ = ch2_probe(
                        f"""SELECT device_name FROM netdev.device_info
                            WHERE device_ip = '202.38.{suffix}' LIMIT 1 FORMAT TSV"""
                    )
                    if rows6 and rows6[0] and rows6[0][0].strip():
                        return rows6[0][0].strip(), desc
    return "", desc


_AGG_PORT_RE = re.compile(
    r"^(BAGG|Eth-?Trunk|Bridge-Aggregation|Port-?Channel|Route-Aggregation)", re.I)


def _is_aggregate_port(port: str) -> bool:
    """这个端口名是不是"多个物理口捆出来的聚合口"。"""
    return bool(_AGG_PORT_RE.match((port or "").strip()))


def _lldp_peer_detail(device: str, port: str, wa: str, wb: str) -> tuple[str, str]:
    """返回 (LLDP 对端设备名, 对端互联端口名 neighbor_interface)，按 15 分钟拓扑桶缓存。"""
    return memo(
        ("lldp_peer", device, port, _ts_bucket(wa, 900), _ts_bucket(wb, 900)),
        lambda: _lldp_peer_detail_uncached(device, port, wa, wb),
    )


def _lldp_peer_detail_uncached(device: str, port: str, wa: str, wb: str) -> tuple[str, str]:
    ip_cond = _dev_ip_cond(device, wa)
    rows, _ = ch2_probe(
        f"""SELECT key FROM netdev.lldp_neighbors
            WHERE device_name = '{_esc(device)}'{ip_cond} AND path = 'interface'
              AND trimBoth(value) = '{_esc(port)}' AND collection_time BETWEEN '{wa}' AND '{wb}'
            ORDER BY collection_time DESC LIMIT 1 FORMAT TSV"""
    )
    if not rows or not rows[0]:
        return "", ""
    key = rows[0][0]
    host, _ = ch2_probe(
        f"""SELECT value FROM netdev.lldp_neighbors
            WHERE device_name = '{_esc(device)}'{ip_cond} AND key = '{_esc(key)}'
              AND path = 'hostname' AND collection_time BETWEEN '{wa}' AND '{wb}'
            ORDER BY collection_time DESC LIMIT 1 FORMAT TSV"""
    )
    hname = host[0][0].strip() if (host and host[0]) else ""
    nbr_port = ""
    if ch2_probe is _ORIG_CH2_PROBE:
        np_rows, _ = ch2_probe(
            f"""SELECT value FROM netdev.lldp_neighbors
                WHERE device_name = '{_esc(device)}'{ip_cond} AND key = '{_esc(key)}'
                  AND path = 'neighbor_interface' AND collection_time BETWEEN '{wa}' AND '{wb}'
                ORDER BY collection_time DESC LIMIT 1 FORMAT TSV"""
        )
        if np_rows and np_rows[0]:
            nbr_port = _clean_port(np_rows[0][0])

    by_name, by_ip = _netdev_directory(wa)
    resolved = ""
    if hname:
        if not by_name or hname in by_name:
            resolved = hname
        else:
            short_h = hname.split(".", 1)[0]
            if short_h in by_name:
                resolved = short_h
    if not resolved:
        mgmt, _ = ch2_probe(
            f"""SELECT value FROM netdev.lldp_neighbors
                WHERE device_name = '{_esc(device)}'{ip_cond} AND key = '{_esc(key)}'
                  AND path = 'mgmt_addr_v4' AND collection_time BETWEEN '{wa}' AND '{wb}'
                ORDER BY collection_time DESC LIMIT 1 FORMAT TSV"""
        )
        mgmt_ip = mgmt[0][0].strip() if (mgmt and mgmt[0]) else ""
        if mgmt_ip:
            if mgmt_ip in by_ip:
                resolved = by_ip[mgmt_ip]
            else:
                with contextlib.suppress(ValueError):
                    safe_m = check_ip(mgmt_ip)
                    r_dev, _ = ch2_probe(
                        f"""SELECT device_name FROM netdev.device_info
                            WHERE device_ip = '{safe_m}' LIMIT 1 FORMAT TSV"""
                    )
                    if r_dev and r_dev[0] and r_dev[0][0].strip():
                        resolved = r_dev[0][0].strip()
    return (resolved or hname), nbr_port


def _lldp_peer(device: str, port: str, wa: str, wb: str) -> str:
    """LLDP 里该本地口的对端设备名（支持 `hostname` 与 `mgmt_addr_v4` 双路解析），查不到返回空串。"""
    peer_name, _nbr_port = _lldp_peer_detail(device, port, wa, wb)
    return peer_name


def _resolve_port_peers(device: str, port: str, swa: str, swb: str) -> dict[str, str]:
    """统一提取端口的描述对端、LLDP 对端（含对端入向口）及 l1_bagg 聚合口物理成员对端。"""
    peer_d, desc = _desc_peer(device, port, swa, swb)
    peer_l, nbr_port = _lldp_peer_detail(device, port, swa, swb)
    via_member = ""
    if _is_aggregate_port(port) and (not peer_d or not peer_l):
        members = _bagg_members(device, port, swa, swb)
        m_descs: list[str] = []
        m_peers_d: set[str] = set()
        m_peers_l: set[str] = set()
        m_nbr_ports: dict[str, str] = {}
        first_mp_d = ""
        first_mp_l = ""
        for mp in members[:8]:
            if not peer_d:
                pd, md = _desc_peer(device, mp, swa, swb)
                if md and md not in m_descs:
                    m_descs.append(f"{mp}:{md}")
                if pd:
                    m_peers_d.add(pd)
                    first_mp_d = first_mp_d or mp
            if not peer_l:
                pl, np = _lldp_peer_detail(device, mp, swa, swb)
                if pl:
                    m_peers_l.add(pl)
                    if np:
                        m_nbr_ports[pl] = np
                    first_mp_l = first_mp_l or mp
        if not desc and m_descs:
            desc = " / ".join(m_descs[:2])
        if not peer_d and len(m_peers_d) == 1:
            peer_d = next(iter(m_peers_d))
            via_member = first_mp_d
        if not peer_l and len(m_peers_l) == 1:
            peer_l = next(iter(m_peers_l))
            nbr_port = nbr_port or m_nbr_ports.get(peer_l, "")
            via_member = via_member or first_mp_l
    return {
        "desc_peer": peer_d,
        "desc": desc,
        "lldp_peer": peer_l,
        "lldp_remote_port": nbr_port,
        "member": via_member,
    }


def device_has_vlan(device: str, vlan: str, wa: str, wb: str) -> bool | None:
    """这台设备上有没有这个 VLAN。None = 判断不了（设备不认识或窗口内无采集快照，绝不缓存故障态）。"""
    if not vlan or not device or device.startswith("IP:"):
        return None
    return memo(
        ("has_vlan", device, str(vlan), _ts_bucket(wa, 900), _ts_bucket(wb, 900)),
        lambda: _device_has_vlan_uncached(device, vlan, wa, wb),
        cache_none=False,
    )


def _device_has_vlan_uncached(device: str, vlan: str, wa: str, wb: str) -> bool | None:
    by_name, _ = _netdev_directory(wa)
    if by_name:
        if device not in by_name:
            return None
    else:
        known, _ = ch2_probe(
            f"""SELECT count() FROM netdev.device_info
                WHERE device_name = '{_esc(device)}' LIMIT 1 FORMAT TSV"""
        )
        try:
            if not known or int(known[0][0]) == 0:
                return None          # 设备库不认识这个名字，不能说它"不承载这个 VLAN"
        except (TypeError, ValueError, IndexError):
            return None
    ip_cond = _dev_ip_cond(device, wa)
    rows, err = ch2_probe(
        f"""SELECT count() FROM netdev.vlan_info
            WHERE device_name = '{_esc(device)}'{ip_cond} AND key = '{_esc(vlan)}'
              AND collection_time BETWEEN '{wa}' AND '{wb}' FORMAT TSV"""
    )
    if err or not rows:
        return None
    try:
        if int(rows[0][0]) > 0:
            return True
    except (ValueError, IndexError):
        return None
    # 实库模式下核实该设备在窗口内是否有任何 vlan_info 采集快照（避免未轮到 90m 采集时误判为不承载该 VLAN）
    if ch2_probe is _ORIG_CH2_PROBE:
        any_rows = ch2_soft(
            f"""SELECT count() FROM netdev.vlan_info
                WHERE device_name = '{_esc(device)}'{ip_cond}
                  AND collection_time BETWEEN '{wa}' AND '{wb}' FORMAT TSV"""
        )
        try:
            if not any_rows or int(any_rows[0][0]) == 0:
                return None
        except (ValueError, IndexError):
            return None
    return False


def _port_mac_count(device: str, port: str, wa: str, wb: str) -> int | None:
    """该端口上挂了几个不同 MAC。None = 查询失败，不写入缓存。"""
    return memo(
        ("port_macs", device, port, _ts_bucket(wa, 300), _ts_bucket(wb, 300)),
        lambda: _port_mac_count_uncached(device, port, wa, wb),
        cache_none=False,
    )


def _port_mac_count_uncached(device: str, port: str, wa: str, wb: str) -> int | None:
    ip_cond = _dev_ip_cond(device, wa)
    rows, err = ch2_probe(
        f"""SELECT uniqExact(key) FROM netdev.mac_table
            WHERE device_name = '{_esc(device)}'{ip_cond} AND path = 'interface'
              AND splitByWhitespace(value)[1] = '{_esc(port)}'
              AND collection_time BETWEEN '{wa}' AND '{wb}' FORMAT TSV"""
    )
    if err:
        return None
    try:
        return int(float(rows[0][0]))
    except (TypeError, ValueError, IndexError):
        return 0


def _device_mac_ports(device: str, mac_dash: str, wa: str, wb: str) -> list[str]:
    """这个 MAC 在这台交换机的哪些端口上。"""
    ip_cond = _dev_ip_cond(device, wa)
    rows, _ = ch2_probe(
        f"""SELECT DISTINCT splitByWhitespace(value)[1] AS p FROM netdev.mac_table
            WHERE device_name = '{_esc(device)}'{ip_cond} AND key = '{_esc(mac_dash)}'
              AND path = 'interface' AND collection_time BETWEEN '{wa}' AND '{wb}'
            FORMAT TSV"""
    )
    ports = []
    for r in (rows or []):
        if r and r[0].strip():
            cp = _clean_port(r[0])
            if cp and cp not in ports:
                ports.append(cp)
    return ports


def _device_ip(device: str) -> str:
    """设备库里的设备名 → 管理 IP。查不到返回空串（沿用库查询的失败语义）。"""
    if not device or device.startswith("IP:"):
        return ""
    by_name, _ = _netdev_directory()
    if device in by_name:
        return by_name[device][0]
    rows, _ = ch2_probe(
        f"""SELECT toString(device_ip) FROM netdev.device_info
            WHERE device_name = '{_esc(device)}' LIMIT 1 FORMAT TSV"""
    )
    return rows[0][0].strip() if rows else ""


_LEDGER_CACHE: dict[tuple[str, int], dict[str, Any] | None] = {}


def device_ledger(ip: Any, timeout: float = 6) -> dict[str, Any] | None:
    """认证库台账（radiusview.net_device_infos）里这个管理 IP 的登记情况。

    为什么需要它：设备库（netdev）查不到某台设备时，只有台账能回答「这台设备到底
    存不存在、纳没纳管」。四种结论对应四种动作（补采 / 修采集 / 先确认地址性质 /
    不下结论），混成一句「没纳入采集」就把责任推给了采集，实际上可能是设备早就
    下线、也可能只是数据没入库。

    实测（2026-11-17，6,085 台交换机）：台账标 OK 的 98.0% 在设备库有数据，
    标 Failed 的只有 4.3% 有——所以 status 是「设备库能不能答」的可靠预测指标。

    Returns:
        {"hostname","typ","category","status","ok","update_time","found": True}  有登记
        {"hostname": ip, "found": False}                                         无登记
        None                                                                     台账查不了
    注意 None 和 found=False 是两件事：前者不能据此下任何结论，后者是「确实没登记」。
    """
    addr = str(ip or "").strip()
    if not addr:
        return None
    # 台账按天更新，同一个地址在同一批报告里会被反复问到，按 5 分钟缓存够用。
    ckey = (addr, int(time.time() // 300))
    if ckey in _LEDGER_CACHE:
        return _LEDGER_CACHE[ckey]

    def _q(cur):
        cur.execute(
            """SELECT hostname, typ, category, status, update_time
               FROM net_device_infos
               WHERE hostname = %s AND deleted_at IS NULL
               ORDER BY update_time DESC, id DESC
               LIMIT 1""",
            (addr,),
        )
        # 用一层字典包住：maria_soft 用 None 表示「查询失败」，
        # 而「查到了但没有这一行」也是 None——不包住就分不开这两件事。
        return {"row": cur.fetchone()}

    got = maria_soft(_q, default=None, timeout=timeout)
    if got is None:
        return None                     # 台账查不了就别缓存，下次还要试
    row = got["row"]
    if row is None:
        result: dict[str, Any] = {"hostname": addr, "found": False}
    else:
        host, typ, cat, status, upd = row
        result = {
            "hostname": str(host or addr),
            "typ": str(typ or ""),
            "category": str(cat or ""),
            "status": str(status or ""),
            "ok": str(status or "").strip().upper() == "OK",
            "update_time": str(upd or ""),
            "found": True,
        }
    if len(_LEDGER_CACHE) > 2000:
        _LEDGER_CACHE.clear()
    _LEDGER_CACHE[ckey] = result
    return result


def ledger_clause(led: dict[str, Any] | None) -> str:
    """把台账结论压成一句可直接接在「设备库查不到」后面的解释。

    措辞分开写是刻意的：三种情况的下一步动作不同（补采 / 修采集 / 别追了）。
    """
    if led is None:
        return "认证库台账也查不到（台账不可用），无法判断是没采集还是设备不存在"
    if not led.get("found"):
        # 台账是按「设备自身管理 IP」登记的；描述里写的也可能是对端的管理网段地址、
        # 运营商线路地址（实测 218.104.71.161 就是联通线路），所以只能说"没登记"，
        # 不能反推"这台设备不存在"。
        return ("认证库台账里没有这个管理 IP 的登记：可能是这台设备没纳管，"
                "也可能描述写的是对端管理网段/线路地址")
    cat = led.get("category") or "设备"
    typ = led.get("typ") or ""
    head = f"认证库台账登记为 {cat}" + (f"（{typ}）" if typ else "")
    if led.get("ok"):
        return f"{head}，status=OK：已纳管、只是数据还没入库，需要补采"
    status = (led.get("status") or "").strip()
    if len(status) > 30:
        status = status[:30] + "…"
    # 采集失败要带最后更新时间：Failed 状态如果是一年前的，说明不是"刚才抖了一下"。
    upd = (led.get("update_time") or "")[:10]
    tail = f"，最后更新 {upd}" if upd else ""
    return (f"{head}，status={status or '异常'}（采集失败{tail}），"
            f"修好采集才能继续往下跳")


def l2_descend(device: str, port: str, mac_dash: str, wa: str, wb: str,
               want_vlan: str = "", max_hops: int = 6,
               slow_wa: str | None = None, slow_wb: str | None = None) -> list[dict[str, Any]]:
    """从「L3 设备报告的那个口」出发，逐跳往下找真正的接入口。

    升级要点：
      1. 慢表（vlan_info / lldp_neighbors / l1_bagg / device_interfaces.description）按 90 分钟
         采集周期自动使用 `slow_wa ~ slow_wb`（默认 ±2.5 小时），MAC 表保持 `wa ~ wb` 紧窗口；
      2. 遇到聚合口（BAGG / Eth-Trunk）自动穿透 `netdev.l1_bagg` 物理成员口提取描述与 LLDP，
         若成员口指明已纳管下游交换机则继续下跳；
      3. 若描述指向的旧设备不承载目标 VLAN，而 LLDP 邻居承载该 VLAN，自动回退采用 LLDP 现网邻居；
      4. 下游交换机出现多个端口时，优先排除 STP 阻塞口与上联口。
    """
    if slow_wa and slow_wb:
        swa, swb = slow_wa, slow_wb
    elif ch2_probe is _ORIG_CH2_PROBE:
        try:
            t_mid = parse_ts(wa) + (parse_ts(wb) - parse_ts(wa)) / 2
            swa = min(wa, fmt(t_mid - timedelta(minutes=150)))
            swb = max(wb, fmt(t_mid + timedelta(minutes=150)))
        except Exception:
            swa, swb = wa, wb
    else:
        swa, swb = wa, wb

    hops: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    visited: set[str] = set()          # 走过的设备：两台核心之间的互联会让路径来回弹
    cur_dev, cur_port = device, port
    for _ in range(max(1, max_hops)):
        if not cur_dev or not cur_port:
            break
        visited.add(cur_dev)
        if (cur_dev, cur_port) in seen:
            hops.append({"device": cur_dev, "port": cur_port, "macs": None,
                         "desc": "", "peer": "", "verdict": "loop",
                         "note": "又回到走过的端口，停止"})
            break
        seen.add((cur_dev, cur_port))
        macs = _port_mac_count(cur_dev, cur_port, wa, wb)
        pinfo = _resolve_port_peers(cur_dev, cur_port, swa, swb)
        peer = pinfo["desc_peer"]
        desc = pinfo["desc"]
        lldp_alt = pinfo["lldp_peer"]
        member_port = pinfo["member"]
        peer_src = "desc" if peer else ""

        hop: dict[str, Any] = {
            "device": cur_dev, "port": cur_port, "macs": macs, "desc": desc,
            "peer": peer, "peer_src": peer_src,
            "member_port": member_port, "verdict": "", "note": "",
        }
        hops.append(hop)
        if macs is None:
            hop["verdict"] = "unknown"
            hop["note"] = "设备库查询失败，不算「查无此口」"
            break
        if 1 <= macs <= 8:
            if _is_aggregate_port(cur_port):
                # 若聚合口（或其 l1_bagg 物理成员口）明确指向一台已纳管下游交换机，继续往下跳；
                # 否则不能把逻辑聚合口当成终端物理接入口。
                cand_agg_peer = peer if (peer and not peer.startswith("IP:")) else (
                    lldp_alt if (lldp_alt and not lldp_alt.startswith("IP:")) else ""
                )
                if not cand_agg_peer or cand_agg_peer in visited:
                    hop["verdict"] = "aggregate"
                    hop["note"] = (f"该口只挂 {macs} 个 MAC，但 `{cur_port}` 是聚合口"
                                   f"（多个物理口捆成的一条链路），不是终端接入口；"
                                   f"只能说明这条链路通到这里，具体接哪台设备要现场核实")
                    break
            else:
                hop["verdict"] = "access"
                hop["note"] = f"该端口只挂 {macs} 个 MAC，是终端接入口"
                break

        if not peer and lldp_alt:
            peer = lldp_alt
            hop["peer"] = peer
            hop["peer_src"] = "lldp"
            hop["note"] = (
                f"经聚合口成员 `{member_port}` 的 LLDP 识别对端"
                if member_port else "端口描述没写对端，用 LLDP 兜底"
            )
        elif peer and member_port:
            hop["note"] = f"经聚合口物理成员 `{member_port}` 解析对端"

        if not peer:
            hop["verdict"] = "open"
            if desc:
                hop["note"] = (f"端口描述写的是「{desc}」，但没匹配到设备库里的设备"
                               f"（LLDP 也没有对端），无法继续往下跳")
            else:
                hop["note"] = "端口描述和 LLDP 都没给出对端，只能定位到这台设备"
            break
        if peer.startswith("IP:"):
            peer_ip = peer[3:]
            # 若描述里写的对端 IP 未入库，但同端口 LLDP 给出了已纳管对端，优先用现网 LLDP 继续下钻
            if lldp_alt and not lldp_alt.startswith("IP:") and lldp_alt not in visited:
                peer = lldp_alt
                hop["peer"] = peer
                hop["peer_src"] = "lldp"
                hop["note"] = f"描述指向 {peer_ip} 未入库，改用同口现网 LLDP 对端 `{peer}`"
            else:
                led = device_ledger(peer_ip)
                hop["peer_ledger"] = led
                hop["verdict"] = "open"
                hop["note"] = (f"描述指向 {peer_ip}，设备库里没有它的数据；"
                               f"{ledger_clause(led)}")
                break
        if peer in visited:
            hop["verdict"] = "loop"
            hop["note"] = (f"对端 `{peer}` 是已经走过的设备（两台设备之间的互联链路），"
                           f"再往下就是绕圈，停止")
            break
        if want_vlan:
            has = device_has_vlan(peer, want_vlan, swa, swb)
            # 若人工描述陈旧导致 VLAN 不匹配，但现网 LLDP 指向另一台确实承载该 VLAN 的设备，自动纠偏
            if has is False and hop["peer_src"] == "desc" and lldp_alt and lldp_alt != peer and lldp_alt not in visited:
                alt_has = device_has_vlan(lldp_alt, want_vlan, swa, swb)
                if alt_has is True:
                    hop["note"] = f"描述对端 `{peer}` 不承载 VLAN {want_vlan}，改走承载该 VLAN 的现网 LLDP 对端 `{lldp_alt}`"
                    peer = lldp_alt
                    hop["peer"] = peer
                    hop["peer_src"] = "lldp"
                    has = True
            hop["peer_vlan_ok"] = has
            if has is False:
                hop["verdict"] = "vlan_mismatch"
                hop["note"] = (f"对端 `{peer}` 不承载 VLAN {want_vlan}，"
                               f"说明这是过期邻居/无关设备，不该继续往下走")
                break
        ports = _device_mac_ports(peer, mac_dash, wa, wb)
        # 排除对端交换机朝向本上游设备的入向互联口（neighbor_interface），防止把上游回灌进来的学习记录当成下联口
        remote_in_port = pinfo.get("lldp_remote_port", "") if peer == lldp_alt else ""
        if remote_in_port and remote_in_port in ports:
            ports = [p for p in ports if p != remote_in_port]
        if not ports:
            peer_ip = _device_ip(peer)
            led = device_ledger(peer_ip) if peer_ip else None
            hop["peer_ledger"] = led
            hop["verdict"] = "stale"
            base = (f"对端 `{peer}` 的 MAC 表里没有这条记录"
                    f"（上游有、下游无）")
            if led and led.get("found") and not led.get("ok"):
                hop["note"] = f"{base}；{ledger_clause(led)}"
            elif led and led.get("found"):
                hop["note"] = (f"{base}；认证库台账显示它采集正常（status=OK），"
                               f"更像是 MAC 已老化")
            elif led is not None:
                hop["note"] = (f"{base}；认证库台账里没有这台设备的登记，"
                               f"无法判断是老化还是漏采")
            else:
                hop["note"] = f"{base}；可能是 MAC 老化或该设备采集缺失"
            break
        if len(ports) > 1:
            stp_blk = _stp_blocking_ports(peer, ports, swa, swb)
            active_ports = [p for p in ports if p not in stp_blk] or ports
            role_ord = {"接入": 0, "上联": 1, "聚合": 2, "核心": 3}
            active_ports.sort(key=lambda p: (role_ord.get(_port_role(peer, p), 9), p))
            ports = active_ports
        hop["verdict"] = "down"
        hop["note"] = hop["note"] or f"继续下跳到 {peer}"
        cur_dev, cur_port = peer, ports[0]
    return hops


def _port_fanout_at(cands: list[dict[str, Any]], wa: str, wb: str) -> dict[tuple[str, str], int]:
    """每个 (交换机, 端口) 在**指定时间窗内**挂了几个 MAC（先滤出已缓存的公共上联口，只对未命中口做单次批量查询并回填缓存）。"""
    if not cands:
        return {}
    b_wa, b_wb = _ts_bucket(wa, 300), _ts_bucket(wb, 300)
    if ch2_probe is _ORIG_CH2_PROBE and len(cands) > 2:
        out_batch: dict[tuple[str, str], int] = {}
        missing: list[dict[str, Any]] = []
        sig = _mock_signature()
        now_ts = time.time()
        with _MEMO_LOCK:
            for c in cands:
                ck = (sig, ("port_macs", c["device"], c["port"], b_wa, b_wb))
                hit = _MEMO.get(ck)
                if hit is not None and now_ts < hit[0]:
                    _MEMO_STATS["hits"] += 1
                    out_batch[(c["device"], c["port"])] = int(hit[1])
                else:
                    missing.append(c)
        if not missing:
            return out_batch
        if len(missing) <= 2:
            for cand in missing:
                n = _port_mac_count(cand["device"], cand["port"], wa, wb)
                if n is not None:
                    out_batch[(cand["device"], cand["port"])] = n
            return out_batch
        clauses: list[str] = []
        for c in missing:
            dev_e = _esc(c["device"])
            port_e = _esc(c["port"])
            ip_c = _dev_ip_cond(c["device"], wa)
            clauses.append(
                f"(device_name = '{dev_e}'{ip_c} AND splitByWhitespace(value)[1] = '{port_e}')"
            )
        rows, err = ch2_probe(
            f"""SELECT device_name, splitByWhitespace(value)[1] AS p, uniqExact(key)
                FROM netdev.mac_table
                WHERE collection_time BETWEEN '{wa}' AND '{wb}'
                  AND path = 'interface' AND ({' OR '.join(clauses)})
                GROUP BY device_name, p FORMAT TSV"""
        )
        if not err and rows is not None:
            fresh_map: dict[tuple[str, str], int] = {(c["device"], c["port"]): 0 for c in missing}
            for r in rows:
                if len(r) >= 3:
                    with contextlib.suppress(TypeError, ValueError):
                        fresh_map[(r[0], r[1].strip())] = int(float(r[2]))
            exp_ts = time.time() + float(getattr(config, "BATCH_MEMO_TTL", 3600.0))
            with _MEMO_LOCK:
                if len(_MEMO) >= _MEMO_MAX:
                    _MEMO.clear()
                for (d_k, p_k), cnt_v in fresh_map.items():
                    _MEMO[(sig, ("port_macs", d_k, p_k, b_wa, b_wb))] = (exp_ts, cnt_v)
            out_batch.update(fresh_map)
            return out_batch
    out: dict[tuple[str, str], int] = {}
    for cand in cands:
        n = _port_mac_count(cand["device"], cand["port"], wa, wb)
        if n is not None:
            out[(cand["device"], cand["port"])] = n
    return out


def _port_fanout(cands: list[dict[str, Any]]) -> dict[tuple[str, str], int]:
    """每个 (交换机, 端口) 上挂了几个不同的 MAC，只看最近 30 分钟。"""
    if not cands:
        return {}
    now_dt = datetime.now()
    lo, hi = fmt(now_dt - timedelta(minutes=30)), fmt(now_dt + timedelta(minutes=5))
    conds = " OR ".join(
        f"(device_name = '{c['device'].replace(chr(39), '')}' AND splitByWhitespace(value)[1] = '{c['port'].replace(chr(39), '')}')"
        for c in cands
    )
    rows = ch2_soft(
        f"""SELECT device_name, splitByWhitespace(value)[1] AS p, uniqExact(key) FROM netdev.mac_table
            WHERE collection_time BETWEEN '{lo}' AND '{hi}'
              AND path = 'interface' AND ({conds})
            GROUP BY device_name, p FORMAT TSV"""
    )
    return {(r[0], r[1].strip()): int(float(r[2] or 0)) for r in rows if len(r) >= 3}


def mac_location_trace(mac: Any, at: Any) -> dict[str, Any] | None:
    """在已知终端 MAC（但 `lan_statuses` 停更导致缺物理位置）时，直接从 `ac_client_info` 与 `mac_table` 补齐接入位置。"""
    if not config.DEVICE_DB or ch2_probe is not _ORIG_CH2_PROBE:
        return None
    mac_d = _mac_dash(str(mac or ""))
    if not mac_d:
        return None
    try:
        ref = parse_ts(at)
    except Exception:
        return None

    wl = wireless_by_mac(mac_d, ref)
    if wl and wl.get("ap_name"):
        return {
            "kind": "wireless_ap",
            "location": f"无线 AP {wl['ap_display']}",
            "ap": wl["ap_display"],
            "ac": wl.get("ac") or "",
            "vlan": wl.get("vlan") or "",
            "confidence": "高（无线控制器实时关联 AP）",
        }

    wa, wb = fmt(ref - timedelta(minutes=45)), fmt(ref + timedelta(minutes=45))
    rows = ch2_soft(
        f"""SELECT device_name, path, splitByWhitespace(value)[1] FROM netdev.mac_table
            WHERE collection_time BETWEEN '{wa}' AND '{wb}'
              AND key = '{mac_d}' AND path IN ('interface', 'vlan')
            GROUP BY device_name, path, 3 LIMIT 40 FORMAT TSV"""
    )
    if not rows:
        return None
    by_dev: dict[str, dict[str, str]] = {}
    for r in rows:
        if len(r) >= 3:
            by_dev.setdefault(r[0], {})[r[1]] = r[2].strip()
    cands = []
    for dname, info in by_dev.items():
        p = _clean_port(info.get("interface", ""))
        if p:
            cands.append({"device": dname, "port": p, "vlan": info.get("vlan", ""), "role": _port_role(dname, p)})
    if not cands:
        return None
    ord_r = {"接入": 0, "上联": 1, "聚合": 2, "核心": 3}
    cands.sort(key=lambda c: (ord_r.get(c["role"], 9), c["device"]))
    fanout = _port_fanout_at(cands[:12], wa, wb)
    for c in cands:
        c["macs"] = fanout.get((c["device"], c["port"]), -1)
    direct = [c for c in cands if 1 <= c["macs"] <= 8 and not _is_aggregate_port(c["port"]) and c["role"] == "接入"]
    if direct:
        direct.sort(key=lambda c: (c["macs"], c["device"]))
        best = direct[0]
        vname = vlan_label(best["device"], best["vlan"], ref) if best["vlan"] else ""
        vdisp = format_vlan(best["vlan"], vname)
        return {
            "kind": "wired_access",
            "location": f"{best['device']} / {best['port']}" + (f"（VLAN {vdisp}）" if vdisp else ""),
            "switch": best["device"],
            "port": best["port"],
            "vlan": best["vlan"],
            "vlan_name": vname,
            "macs": best["macs"],
            "confidence": "高（独占接入口）" if best["macs"] <= 3 else "中（接入口）",
        }
    return None


# --------------------------------------------------------------------------
# MariaDB（线程安全 LIFO 长连接池 + 断线透明重连 + 常驻超时守护线程池）
# --------------------------------------------------------------------------
_MARIA_POOL_LOCK = threading.Lock()
_MARIA_POOL_DSN: tuple[Any, ...] | None = None
_MARIA_IDLE_POOL: queue.LifoQueue[tuple[float, pymysql.connections.Connection]] = queue.LifoQueue(
    maxsize=max(8, int(getattr(config, "MARIA_POOL_MAX", 16)))
)
class _DaemonCallPool:
    """纯 daemon 守护工作线程池：既消除每次查询新建 OS 线程的开销，又避免 ThreadPoolExecutor 的 atexit 阻塞进程退出。"""

    def __init__(self, max_workers: int):
        self._max = max(4, int(max_workers))
        self._q: queue.Queue[tuple[Any, dict[str, Any], threading.Event]] = queue.Queue()
        self._lock = threading.Lock()
        self._workers = 0
        self._idle = 0

    def _worker_loop(self) -> None:
        while True:
            with self._lock:
                self._idle += 1
            fn, box, evt = self._q.get()
            with self._lock:
                self._idle -= 1
            try:
                box["val"] = fn()
            except BaseException as exc:  # noqa: BLE001
                box["err"] = exc
            finally:
                evt.set()

    def run_with_timeout(self, fn: Any, timeout: float) -> tuple[bool, Any, BaseException | None]:
        box: dict[str, Any] = {}
        evt = threading.Event()
        with self._lock:
            if self._idle == 0 and self._workers < self._max:
                self._workers += 1
                th = threading.Thread(target=self._worker_loop, name=f"maria-daemon-{self._workers}", daemon=True)
                th.start()
        self._q.put((fn, box, evt))
        if not evt.wait(timeout):
            # 若已有全量线程均挂死在半死隧道 socket 上，允许临时补建一个一次性 daemon 线程兜底
            with self._lock:
                if self._workers >= self._max and self._idle == 0:
                    self._max += 1
            return False, None, None
        return True, box.get("val"), box.get("err")


_MARIA_IDLE_TTL = 180.0
_MARIA_PING_INTERVAL = 15.0
_MARIA_DAEMON_POOL = _DaemonCallPool(max(24, int(getattr(config, "MARIA_PARALLEL_MAX", 16)) * 2))


def _current_maria_dsn() -> tuple[Any, ...]:
    return (
        config.DB_HOST,
        int(config.DB_PORT),
        getattr(config, "DB_SOCKET", ""),
        config.DB_USER,
        config.DB_PASS,
        config.DB_NAME,
    )


def _new_maria_conn() -> pymysql.connections.Connection:
    sock = getattr(config, "DB_SOCKET", "")
    return pymysql.connect(
        host=config.DB_HOST,
        port=config.DB_PORT,
        user=config.DB_USER,
        password=config.DB_PASS,
        database=config.DB_NAME,
        charset="utf8mb4",
        autocommit=True,  # 只读查询开启 autocommit，保证连接复用时每次 SELECT 读取最新 MVCC 快照且不积压 Undo
        connect_timeout=8,
        read_timeout=60,
        **({"unix_socket": sock} if sock else {}),
    )


def _drain_maria_pool() -> None:
    while True:
        try:
            _ts, old_conn = _MARIA_IDLE_POOL.get_nowait()
        except queue.Empty:
            break
        with contextlib.suppress(Exception):
            old_conn.close()


def _acquire_maria_conn() -> tuple[pymysql.connections.Connection, bool]:
    """返回 (连接对象, 是否来自空闲池复用)。"""
    global _MARIA_POOL_DSN
    dsn = _current_maria_dsn()
    with _MARIA_POOL_LOCK:
        if _MARIA_POOL_DSN != dsn:
            _drain_maria_pool()
            _MARIA_POOL_DSN = dsn

    now_ts = time.time()
    while True:
        try:
            last_used, cand = _MARIA_IDLE_POOL.get_nowait()
        except queue.Empty:
            break
        idle_sec = now_ts - last_used
        if not getattr(cand, "open", False) or idle_sec > _MARIA_IDLE_TTL:
            with contextlib.suppress(Exception):
                cand.close()
            continue
        if idle_sec > _MARIA_PING_INTERVAL:
            try:
                cand.ping(reconnect=True)
            except Exception:  # noqa: BLE001
                with contextlib.suppress(Exception):
                    cand.close()
                continue
        return cand, True

    return _new_maria_conn(), False


def _release_maria_conn(conn: pymysql.connections.Connection | None, broken: bool = False) -> None:
    if conn is None:
        return
    if broken or not getattr(conn, "open", False):
        with contextlib.suppress(Exception):
            conn.close()
        return
    try:
        _MARIA_IDLE_POOL.put_nowait((time.time(), conn))
    except queue.Full:
        with contextlib.suppress(Exception):
            conn.close()


class _PooledCursorProxy:
    """对连接池复用的游标做首条语句断线透明重连（解决 SSH 隧道静默断流导致的 2006/2013 假报错）。"""

    def __init__(self, conn: pymysql.connections.Connection, reused: bool):
        self.conn = conn
        self._cur = conn.cursor()
        self._can_retry_first = reused

    def execute(self, query: str, args: Any = None) -> int:
        first = self._can_retry_first
        self._can_retry_first = False
        try:
            return self._cur.execute(query, args)
        except (pymysql.err.OperationalError, pymysql.err.InterfaceError):
            if not first:
                raise
            with contextlib.suppress(Exception):
                self._cur.close()
            with contextlib.suppress(Exception):
                self.conn.close()
            self.conn = _new_maria_conn()
            self._cur = self.conn.cursor()
            return self._cur.execute(query, args)

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self._cur.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._cur, name)


@contextlib.contextmanager
def maria():
    """认证库长连接池上下文：正常退出归还连接池，任何异常或超时均主动销毁该连接防协议串包。"""
    proxy: _PooledCursorProxy | None = None
    broken = False
    try:
        conn, reused = _acquire_maria_conn()
        proxy = _PooledCursorProxy(conn, reused)
        yield proxy
    except pymysql.MySQLError as exc:
        broken = True
        record_error("maria", "connect", f"{type(exc).__name__}: {exc}")
        raise DBError(f"MariaDB 查询失败: {exc}") from exc
    except BaseException:
        broken = True
        raise
    finally:
        if proxy is not None:
            cur_conn = proxy.conn
            proxy.close()
            _release_maria_conn(cur_conn, broken=broken)


_MARIA_FAILS = 0
_MARIA_FAIL_UNTIL = 0.0


def maria_soft(fn, default=None, timeout: float | None = None):
    """以静默方式执行 MariaDB 操作，失败返回 default（使用独立 `_MARIA_GATE` 与常驻守护线程池）。"""
    global _MARIA_FAIL_UNTIL, _MARIA_FAILS
    if time.time() < _MARIA_FAIL_UNTIL:
        return default  # 刚连着超时过，先快速跳过，别每个查询都再等一轮
    limit = float(timeout or getattr(config, "DB_TIMEOUT", 20))

    def _run() -> Any:
        with _MARIA_GATE:
            with maria() as cur:
                return fn(cur)

    ok_done, val, err = _MARIA_DAEMON_POOL.run_with_timeout(_run, limit)
    if not ok_done:
        record_error("maria", "timeout", f"超过 {limit:.0f}s 未返回，按查不到处理")
        _MARIA_FAILS += 1
        if _MARIA_FAILS >= 3:
            _MARIA_FAIL_UNTIL = time.time() + 120
            _MARIA_FAILS = 0
            record_error("maria", "breaker", "连续超时，暂停 120 秒再试")
        return default
    if err is not None:
        _MARIA_FAILS = 0
        if isinstance(err, DBError):
            return default
        if isinstance(err, pymysql.MySQLError):
            record_error("maria", "query", f"{type(err).__name__}: {err}")
            return default
        raise err
    _MARIA_FAILS = 0
    return val
    return box.get("value")


# --------------------------------------------------------------------------
# 时间
# --------------------------------------------------------------------------
TIME_FMT = "%Y-%m-%d %H:%M:%S"


def parse_ts(value: Any) -> datetime:
    """把 datetime / 字符串 / 带毫秒的时间统一解析成 naive datetime。"""
    if isinstance(value, datetime):
        return value.replace(tzinfo=None, microsecond=0)
    text = str(value).strip()
    if not text:
        raise ValueError("空时间值")
    if "." in text:
        text = text.split(".")[0]
    if text.endswith("Z"):
        text = text[:-1]
    text = re.sub(r"[+-]\d{2}:?\d{2}$", "", text).strip()
    for fmt_str in (TIME_FMT, "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M", "%Y/%m/%d %H:%M:%S", "%Y%m%d%H%M%S"):
        try:
            return datetime.strptime(text, fmt_str)
        except ValueError:
            continue
    raise ValueError(f"无法解析时间: {value!r}")


def fmt(dt: datetime) -> str:
    return dt.replace(microsecond=0).strftime(TIME_FMT)


def window(center: Any, hours: float) -> tuple[datetime, datetime]:
    base = parse_ts(center)
    delta = timedelta(hours=hours)
    return base - delta, base + delta


def merge_window(t0: datetime, t1: datetime, hours: float) -> tuple[datetime, datetime]:
    return t0 - timedelta(hours=hours), t1 + timedelta(hours=hours)


# --------------------------------------------------------------------------
# 网段判定
# --------------------------------------------------------------------------
def _nets(cidrs: Iterable[str]) -> tuple[ipaddress.IPv4Network, ...]:
    return tuple(ipaddress.ip_network(c, strict=False) for c in cidrs)


_OWNED_NETS = _nets(config.CAMPUS_OWNED_CIDRS)
_INFERRED_NETS = _nets(config.CAMPUS_INFERRED_CIDRS)
_NAT_EGRESS_NETS = _nets(config.NAT_EGRESS_CIDRS)
_NAT_GATEWAY_NETS = _nets(config.NAT_GATEWAY_CIDRS)
_NAT_MIDDLE_NETS = _nets(config.NAT_MIDDLE_CIDRS)
_GUEST_NETS = _nets(config.GUEST_NAT_CIDRS)
_CGNAT_NETS = _nets(config.CGNAT_CIDRS)
_FOREIGN_NETS: tuple[tuple[ipaddress.IPv4Network, str], ...] = tuple(
    (ipaddress.ip_network(cidr, strict=False), note)
    for cidr, note in config.FOREIGN_CIDRS.items()
)


@functools.lru_cache(maxsize=8192)
def parse_addr(value: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """宽松解析 IP：容忍 `[v6]:port`、`1.2.3.4:5678`、`%zone`、IPv4-mapped IPv6。

    日志里的 IP 很少是干净的。日志侧见过带端口的、带方括号的、
    v4 映射成 ::ffff: 的，直接 ip_address() 会抛异常，而这些地址恰恰
    是要判定的对象，解析失败会让它被静默归到"校外"。
    """
    text = str(value or "").strip()
    if not text:
        return None
    if text.startswith("[") and "]" in text:
        text = text[1 : text.index("]")]
    elif text.count(":") == 1 and "." in text:      # 1.2.3.4:5678
        text = text.split(":", 1)[0]
    try:
        addr = ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return None
    if addr.version == 6 and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _in_nets(addr: Any, nets: Sequence[ipaddress.IPv4Network]) -> bool:
    return isinstance(addr, ipaddress.IPv4Address) and any(addr in n for n in nets)


@functools.lru_cache(maxsize=8192)
def campus_scope(ip: str) -> str | None:
    """给地址贴层级标签；判不出来返回 None。

    owned / inferred / nat_egress / guest_nat / nat_gateway / foreign。
    CGNAT 不在这里返回——那是"不能路由"的一类，和"是不是校园"是两回事，
    混在一起会让调用方把 100.64.x 当成校园公网地址去查认证库。

    guest_nat 必须排在 ip_kind 和 owned 前面：访客池落在 202.141.160.0/19
    （学校自有段）里，只按网段判会得到 owned，把"几十台设备共用"说成
    "学校自有一台主机"；而权威清单把这段标成 静态-有线，同样不对。
    """
    addr = parse_addr(ip)
    if addr is None or addr.version != 4:
        return None
    # 访客池优先：它是"固定公网地址 + NAT"，和独立主机的处置方式完全不同
    if _in_nets(addr, _GUEST_NETS):
        return "guest_nat"
    # 权威清单优先：它把 222.195.81.x（校园 CGNAT）、211.86.159.x（单位出口）
    # 这类网段判断不出来的共享地址都标出来了，按网段猜会漏
    info = ip_kind(str(ip))
    if info:
        if info["kind"].startswith("NAT") and info["kind"] != "NAT网关内侧":
            return "nat_egress"
        if info["kind"] == "NAT网关内侧":
            return "nat_gateway"
    if _in_nets(addr, _NAT_EGRESS_NETS):
        return "nat_egress"
    if _in_nets(addr, _NAT_GATEWAY_NETS):
        return "nat_gateway"
    if _in_nets(addr, _OWNED_NETS):
        return "owned"
    if _in_nets(addr, _INFERRED_NETS):
        return "inferred"
    if any(addr in net for net, _ in _FOREIGN_NETS):
        return "foreign"
    return None


def foreign_owner(ip: str) -> str | None:
    """校外地址的归属说明，只覆盖实测遇到过的那几段。"""
    addr = parse_addr(ip)
    if not isinstance(addr, ipaddress.IPv4Address):
        return None
    for net, note in _FOREIGN_NETS:
        if addr in net:
            return note
    return None


def is_campus_public(ip: str) -> bool:
    """是否属于学校的公网地址：自有段、实测在用段、NAT 出口及其内侧、访客池。

    NAT 出口和访客池也算——它们确实是学校的地址，只是背后站着几十上百人。
    「是不是独立资产」要看 is_nat_egress / is_guest_nat，不能靠这个函数。
    """
    return campus_scope(ip) in ("owned", "inferred", "nat_egress", "guest_nat", "nat_gateway")


def is_nat_egress(ip: str) -> bool:
    """静态判定：该地址属于 NAT 出口池。

    这是**配置事实**，比 iwan_flow 的查询结果更硬：窗口内没有流记录
    只说明期间没人上网，不代表它不是出口。所以 appears_as_nat_carrier()
    返回 False 时，只要这里为 True，仍必须按出口处理——否则会把一个
    几十人共用的出口误判成独立服务器，连带把同出口下别人的告警标成已处理。
    """
    return campus_scope(ip) == "nat_egress"


def is_guest_nat(ip: str) -> bool:
    """访客无线池：固定公网地址，背后几十台不认证设备。

    它不是"出口"，而是一层 NAT 的入口——访客的设备拿的是这个地址，
    但账号字段一律为空，认证库里只有 MAC。按 IP 找不到人，只能给 MAC 列表。
    """
    return campus_scope(ip) == "guest_nat"


_NAT_SEEN: dict[tuple, bool | None] = {}


def seen_as_nat(ip: str, at: Any, hours: int = 12) -> bool | None:
    """运行面证据：这个地址在 `at` 前后 hours 小时内当过 NAT 转换目标吗。

    为什么还要这一层：八类清单是周级快照，网段常量是手写的。两者都可能
    落后于现场——出口池会停用，地址也会被改作主机用。所以在"常量说它是
    出口"这一步再问一次运行面，代价是两次带时间过滤的计数查询（按小时缓存）。

    返回 True / False；两个源都查不清返回 None（调用方按保守方向处理）。
    """
    addr = str(ip or "").strip()
    if not addr:
        return None
    ts = at if isinstance(at, datetime) else parse_ts(at)
    if ts is None:
        return None
    key = ("seen_nat", addr, ts.strftime("%Y-%m-%d %H"))
    if key in _NAT_SEEN:
        return _NAT_SEEN[key]
    t0, t1 = fmt(ts - timedelta(hours=hours)), fmt(ts + timedelta(hours=hours))

    def count(sql: str) -> int | None:
        rows = ch_soft(sql)
        if not rows or not rows[0]:
            return None                    # 空结果 = 查询失败（count() 总会出一行）
        try:
            return int(rows[0][0])
        except ValueError:
            return None

    flow = count(f"""SELECT toString(count()) FROM logs_db.iwan_flow
                     WHERE start_time BETWEEN '{t0}' AND '{t1}'
                       AND nat_ip = '{addr}' FORMAT TSV""")
    logs = count(f"""SELECT toString(count()) FROM logs_db.nat_logs
                     WHERE timestamp BETWEEN '{t0}' AND '{t1}'
                       AND nat_address = '{addr}' FORMAT TSV""")
    if flow is None and logs is None:
        result: bool | None = None
    else:
        result = ((flow or 0) + (logs or 0)) > 0
    _NAT_SEEN[key] = result
    return result


def single_host_class(ip: str) -> int:
    """八类清单里判成「一台主机」的类别号（1/2/3），否则 0。

    第 1/2/3 类的判据都是主机级证据（MAC 绑定、认证账号、网络设备），
    和"一个地址背后几十上百人"的出口池是互斥的。
    """
    classes = ip_classes()
    if not classes:
        return 0
    return classes.get(str(ip or "").strip(), (0, ""))[0]


def is_shared_nat(ip: str, at: Any = None) -> bool:
    """地址背后是否站着"很多人"，而不是一台主机。

    判定顺序（后一层只在前一层没有答案时生效）：

      1. 八类清单有逐地址判定 → **以清单为准**。判成 NAT-* 就是出口；
         判成第 1/2/3 类（MAC/账号级证据的单台主机）就不是——哪怕手写
         常量把整段划成了出口池。实测 `222.195.81.0/24` 里 `.225–.243`
         是 12 台真实有线设备，`nat_logs` 里一条转换记录都没有。
      2. 访客池（第 7 类）→ 是。
      3. 常量说出口 → 调用方给了时刻就再问一次运行面（§4）；
         没给就信常量（常量是快速路径）。
      4. 其余 → 不是。

    为什么顺序不能反：常量按整段划，段里混着主机时，把一台设备当成
    几十个人的共用口，它的告警既不能按 IP 聚合、也没法定位到人。
    """
    addr = str(ip or "").strip()
    if at is not None:
        from alert_aggregation import load_roles, observed_role
        role, _ = observed_role(load_roles(config.BASE_DIR), addr, at)
        if role:
            return role == "shared"
    kind = (ip_kind(addr) or {}).get("kind") or ""
    if kind.startswith("NAT"):
        return True
    if campus_scope(addr) == "guest_nat":
        return True
    if single_host_class(addr) in (1, 2, 3):
        return False
    if campus_scope(addr) == "nat_egress":
        if at is not None:
            seen = seen_as_nat(addr, at)
            if seen is not None:
                return seen
        return True
    return False


def is_private_or_campus(ip: str) -> bool:
    """是否属于「内部资产」范畴：私网、CGNAT、或校园网公网段。"""
    addr = parse_addr(ip)
    if _in_nets(addr, _CGNAT_NETS):
        return True
    if is_campus_public(ip):
        return True
    if addr is None:
        return False
    if addr.is_private:
        return True
    return False


def is_cgnat(ip: str) -> bool:
    return _in_nets(parse_addr(ip), _CGNAT_NETS)


def direction_of(src_ip: str, dst_ip: str) -> str:
    """返回 INBOUND / OUTBOUND / INTERNAL。

    判定依据：目标是内部资产 → 入向；源是内部资产且目标在外部 → 出向；
    两端都是内部资产 → 横向。

    注意 NAT 出口（218.22.21.0/24、210.45.118.0/24、218.104.71.166 等）和访客池
    （202.141.180-191）也算内部：它们是学校的地址，只是后面站着几十上百个终端。
    旧配置没收录这些段，会把"校内用户经 NAT 出去"误判成 EXTERNAL，
    进而把正常出网当校外攻击源。
    """
    src_in = is_private_or_campus(src_ip)
    dst_in = is_private_or_campus(dst_ip)
    if dst_in and not src_in:
        return "INBOUND"
    if src_in and not dst_in:
        return "OUTBOUND"
    if src_in and dst_in:
        return "INTERNAL"
    return "EXTERNAL"



# --------------------------------------------------------------------------
# 公网 IP 类型（权威清单）
# --------------------------------------------------------------------------
_IP_KINDS: dict[str, dict[str, str]] | None = None
# 数据统一放在 data/；保留根目录旧路径，兼容尚未迁移的调用方
_IP_KINDS_CANDIDATES = (
    "data/公网IP_类型判定_终版.csv",
    "公网IP_类型判定_终版.csv",
)


def ip_kinds() -> dict[str, dict[str, str]]:
    """加载 `公网IP_类型判定_终版.csv`（由 ip_type_audit.py 生成）。

    这份表把校内每个公网地址的类型钉死在数据库证据上，报告里判断
    "这个地址能不能直接指到人"就查它，不再靠网段猜。
    文件不存在时返回空表，调用方退回到网段判断。
    """
    global _IP_KINDS
    if _IP_KINDS is not None:
        return _IP_KINDS
    table: dict[str, dict[str, str]] = {}
    path = next((config.BASE_DIR / c for c in _IP_KINDS_CANDIDATES if (config.BASE_DIR / c).exists()), None)
    if path is not None:
        with path.open(encoding="utf-8-sig") as fh:
            for row in csv.DictReader(fh):
                ip = (row.get("公网 IP") or "").strip()
                if ip:
                    table[ip] = {
                        "kind": row.get("终判类型") or "",
                        "owner": row.get("归属方式") or "",
                        "evidence": row.get("证据") or "",
                    }
    _IP_KINDS = table
    return table


def ip_kind(ip: Any) -> dict[str, str] | None:
    """查一个公网地址的终判类型，查不到返回 None。

    访客池在清单里被标成"静态-有线/静态-共享账号/静态-单设备"，那是按
    "地址被绑给谁"推的，实际这段是 vlan195 访客池、设备一律不认证。
    这里覆盖掉，避免任何直接读 ip_kind 的调用方拿到误导性结论。
    """
    addr = str(ip or "").strip()
    if not addr:
        return None
    if _in_nets(parse_addr(addr), _GUEST_NETS):
        return {
            "kind": "NAT-访客共用",
            "owner": "手工判定",
            "evidence": "vlan195 访客池，每地址 32–90 个 MAC，账号一律 N/A",
        }
    return ip_kinds().get(addr)


def describe_ip(ip: Any) -> str:
    """报告用的一句话：这个地址是谁的、能不能按 IP 直接指人。"""
    # 访客池必须先判：权威清单把这段标成"静态-有线/静态-共享账号"，
    # 按清单说会变成"台账绑定单一 MAC"或"账号共用"，两种说法都不对。
    if is_guest_nat(str(ip or "")):
        return "访客无线共用地址（访客池，设备不认证；只能给 MAC 列表，按 IP 找不到人）"
    info = ip_kind(ip)
    if not info:
        return describe_scope(str(ip or ""))
    kind, evidence = info["kind"], info["evidence"]
    if kind in ("NAT-校园共用", "NAT-校园CGNAT"):
        return f"校园共享出口（{evidence}），必须按端口+时间反查"
    if kind == "NAT-单位出口":
        return f"单位出口地址（{evidence}），只能指到单位、指不到人"
    if kind in ("NAT-线路出口", "NAT出口-线路"):
        return f"线路出口地址（{evidence}），不能按 IP 指人"
    if kind == "静态-绑定":
        return f"固定 IP（{evidence}）"
    if kind == "静态-有线":
        return "有线固定地址（台账绑定单一 MAC）"
    if kind == "静态-单设备":
        return f"单设备地址（{evidence}），只能指到 MAC、指不到人"
    if kind == "静态-独占":
        return f"单账号地址（{evidence}）"
    if kind == "静态-共享账号":
        return f"账号共用地址（{evidence}），只能指到账号"
    if kind in ("动态-BRAS", "动态-轮换", "动态-独占"):
        return f"动态分配地址（{evidence}），按时刻归属"
    if kind == "静态-网络设备":
        return "纳管网络设备地址"
    if kind == "NAT网关内侧":
        return "NAT 网关内侧接口地址"
    return f"{kind}（{evidence}）"

def ip_verdict(ip: Any) -> dict[str, Any]:
    """资产类型判定：**以八类公网 IP 清单（终判表）为唯一依据**。

    为什么要有这一个入口：报告里凡是"这台 IP 是不是一台设备"的判断，都必须
    能指回那份清单。之前入向报告直接调 device_trace，把 NAT 出口当成服务器，
    给出的"接入口"对共享出口毫无意义——清单里 `210.45.118.13` 明写着
    「一层产物·直接出口 / NAT-校园共用 / 1738 个内网源」。

    返回：
        kind      清单终判类型（清单没收录时为空）
        evidence  清单给出的判据原文
        owner     归属方式
        source    "八类清单" / "网段常量" / "无"
        scope     campus_scope() 的结论
        shared    True = 多人共用地址，不能当一台设备、不能给设备定位
        reason    给报告用的一句话
    """
    addr = str(ip or "").strip()
    info = ip_kind(addr)
    scope = campus_scope(addr) or ""
    shared_scopes = ("nat_egress", "guest_nat", "nat_gateway")
    if info:
        kind = info["kind"]
        # 清单里 NAT 开头的都是"地址背后有一群人"，NAT网关内侧另算（那是设备接口）
        shared = kind.startswith("NAT") and kind != "NAT网关内侧"
        if kind == "NAT网关内侧":
            shared = True
        return {
            "kind": kind,
            "evidence": info.get("evidence") or "",
            "owner": info.get("owner") or "",
            "source": "八类清单",
            "scope": scope,
            "shared": shared,
            "reason": describe_ip(addr),
        }
    # 清单没收录：只能用网段常量兜底，并在报告里标出来源，不能装作是清单结论
    if scope in shared_scopes:
        return {
            "kind": "",
            "evidence": "",
            "owner": "",
            "source": "网段常量",
            "scope": scope,
            "shared": True,
            "reason": describe_scope(addr),
        }
    return {
        "kind": "",
        "evidence": "",
        "owner": "",
        "source": "网段常量" if scope else "无",
        "scope": scope,
        "shared": False,
        "reason": describe_scope(addr) if scope else "未判定（既不在八类清单里，也不在已知网段内）",
    }


# --------------------------------------------------------------------------
# 八类清单的「漏判」与「段级先验」
# --------------------------------------------------------------------------
# 清单只收录"有证据能判"的地址。建表时看到过、但判不出来的地址会静默消失：
# 实测 usage 里 21,051 个校内地址中有 2,484 个没进终版表（见 data/未判定_已观测.txt）。
# 对这类地址，报告既不能说"它是第 2 类"（没有证据），也不该一句"无法判定"了事——
# 同 /24 已判地址的构成是可核对、可复现的先验。
#
# 第 8 类「未观测到·保留」是占位，不是对类型的断言，做先验时不计入分母。
PRIOR_MIN_SAMPLE = 8    # 同段已判地址（1~7 类）少于这个数，不做推断
PRIOR_MIN_RATIO = 0.8   # 单一类别占比低于这个数，也不做推断

_IP_CLASSES: dict[str, tuple[int, str]] | None = None
_IP_CLASSES_PATH = "data/公网IP_八类分类_明细.csv"
_NET24_CLASSES: dict[str, dict[int, int]] | None = None


def ip_classes() -> dict[str, tuple[int, str]]:
    """加载 `公网IP_八类分类_明细.csv`：IP → (类别编号, 类别名称)。"""
    global _IP_CLASSES
    if _IP_CLASSES is not None:
        return _IP_CLASSES
    table: dict[str, tuple[int, str]] = {}
    path = config.BASE_DIR / _IP_CLASSES_PATH
    if path.exists():
        with path.open(encoding="utf-8-sig") as fh:
            for row in csv.DictReader(fh):
                ip = (row.get("IP") or "").strip()
                try:
                    no = int((row.get("类别") or "").strip())
                except ValueError:
                    continue
                if ip:
                    table[ip] = (no, (row.get("类别名称") or "").strip())
    _IP_CLASSES = table
    return table


_CLASS_NAMES: dict[int, str] | None = None


def class_name(no: Any) -> str:
    """类别编号 → 中文名（第 8 类「未观测到/保留」也在这里）。"""
    global _CLASS_NAMES
    if _CLASS_NAMES is None:
        names: dict[int, str] = {}
        for _no, name in ip_classes().values():
            names.setdefault(_no, name)
        _CLASS_NAMES = names
    try:
        return _CLASS_NAMES.get(int(no), "")
    except (TypeError, ValueError):
        return ""


def net24_classes(ip: Any) -> dict[int, int]:
    """同一个 /24 里已判地址按类别计数（含第 8 类）。"""
    global _NET24_CLASSES
    if _NET24_CLASSES is None:
        bucket: dict[str, dict[int, int]] = {}
        for addr, (no, _name) in ip_classes().items():
            key = ".".join(addr.split(".")[:3])
            per = bucket.setdefault(key, {})
            per[no] = per.get(no, 0) + 1
        _NET24_CLASSES = bucket
    key = ".".join(str(ip or "").strip().split(".")[:3])
    return dict(_NET24_CLASSES.get(key) or {})


def ip_prior(ip: Any) -> dict[str, Any]:
    """这个地址在八类清单里的**直接结论**；没有收录时，给出同 /24 的段级先验。

    报告里凡是"这是不是一台设备/固定地址"的说法，都必须能落到这里：
      - 清单里有这条 → 引清单的类别和判据（可以核对到 CSV 的那一行）；
      - 清单里没有   → 只能说"没有收录"，再给段级先验（明确标注是推断）；
      - 两者都没有   → 就是"判不了"，不许再往下推。

    返回值（报告直接用）：
        in_table     清单有没有收录这个地址
        class_no     类别编号（1~8），没收录则为 0
        class_name   类别名称，没收录则为空
        kind/evidence/owner  终判表里的原始字段（没收录则为空）
        net24        同 /24 的字符串，如 "202.38.81.0/24"
        net24_dist   {类别编号: 地址数}，含第 8 类
        net24_sample 1~7 类的地址数（做先验的分母）
        prior_no/prior_name/prior_ratio  段级先验（样本不足或不够一致时为 0/""/0）
        enough       样本是否够做先验
    """
    addr = str(ip or "").strip()
    info = ip_kind(addr) or {}
    classes = ip_classes()
    no, name = classes.get(addr, (0, ""))
    if not name and no:
        name = class_name(no)
    if not name and info:
        name = info.get("kind") or ""
    dist = net24_classes(addr)
    sample = sum(n for k, n in dist.items() if 1 <= k <= 7)
    top_no, top_n = 0, 0
    for k, n in dist.items():
        if 1 <= k <= 7 and n > top_n:
            top_no, top_n = k, n
    ratio = (top_n / sample) if sample else 0.0
    enough = sample >= PRIOR_MIN_SAMPLE and ratio >= PRIOR_MIN_RATIO
    return {
        "in_table": bool(no or info),
        "class_no": no,
        "class_name": name,
        "kind": info.get("kind") or "",
        "evidence": info.get("evidence") or "",
        "owner": info.get("owner") or "",
        "net24": (".".join(addr.split(".")[:3]) + ".0/24") if addr.count(".") == 3 else "",
        "net24_dist": dist,
        "net24_sample": sample,
        "prior_no": top_no if enough else 0,
        "prior_name": class_name(top_no) if enough else "",
        "prior_ratio": ratio,
        "enough": enough,
        "registry": registry_block(addr),
    }


_UNJUDGED: list[str] | None = None


def unjudged_addresses() -> list[str]:
    """建表时看到过（出现在 usage 里）、但终版表没收录的校内地址。

    这类地址是清单的漏判：`ip_prior` 说"没收录"时要能给出一个可核对的规模，
    否则读者无法判断"没收录"是个别现象还是系统性缺口。
    口径与 tools/list_unjudged.py 一致，两边不会打架。
    """
    global _UNJUDGED
    if _UNJUDGED is not None:
        return _UNJUDGED
    out: list[str] = []
    path = Path("data/_usage.tsv")
    if path.exists():
        classes = ip_classes()
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            ip = line.split("\t")[0].strip()
            if ip and ip not in classes and campus_scope(ip) in ("owned", "inferred"):
                out.append(ip)
    _UNJUDGED = out
    return out


def registry_block(ip: Any) -> dict[str, str] | None:
    """这个地址落在哪个注册块里、RDAP 登记给谁。

    用途只有一个：解释"为什么这个地址判不出来"。落在 CERNET 区域段
    （210.40.0.0/13 / 114.214.0.0/16 / 211.86.0.0/15 / 222.192.0.0/14）
    里却不在实测子段内的地址，既不是"校外"，也不能认作"校内"，
    只能说"本校未观测到使用"。
    """
    addr = parse_addr(ip)
    if addr is None:
        return None
    for block, name, kind, note in config.CAMPUS_REGISTRY_BLOCKS:
        try:
            net = ipaddress.ip_network(block)
        except ValueError:
            continue
        if addr in net:
            return {"block": block, "name": name, "kind": kind, "note": note}
    return None


def describe_scope(ip: str) -> str:
    """给报告用的一句话说明，避免每处各写一套 if。"""
    scope = campus_scope(ip)
    if scope == "nat_egress":
        return "NAT 出口池（多终端共用，必须带端口反查）"
    if scope == "guest_nat":
        return "访客无线共用地址（不认证，只能指到 MAC）"
    if scope == "nat_gateway":
        return "NAT 设备内侧接口地址"
    if scope == "owned":
        return "学校自有公网段（RDAP 直接登记给 USTC）"
    if scope == "inferred":
        return "校园在用公网段（CERNET 共享段内，边界需 IPAM 复核）"
    if scope == "foreign":
        return f"校外地址：{foreign_owner(ip) or '非本校分配'}"
    if is_cgnat(ip):
        return "CGNAT 地址（RFC6598，不可路由）"
    addr = parse_addr(ip)
    if addr is None:
        return "非法地址"
    if addr.is_private:
        return "内网私有地址"
    # 落在 CERNET 区域段、又不在本校实测子段内：既不是"校外"（它是教育网
    # 地址、很可能是别的学校或本校未采集的段），也不能认作"校内"。
    reg = registry_block(ip)
    if reg and reg["kind"] == "regional":
        return (f"{reg['name']} 区域共享段（{reg['block']}）内，"
                f"本校未观测到使用，需 IPAM 复核")
    return "校外公网地址"


def category_of(attack_name: Any, direction: Any = None) -> str:
    """把设备报上来的手法名归到"入侵 / 违规外联 / 其他"。

    分这个不是学术洁癖：入侵要应急响应（封 IP、查主机、看数据出去没有），
    违规外联要通报整改。混在一起，值班的人不知道该找谁，排序也会被
    ZeroTier 这种心跳流量顶乱。

    判定靠手法名里的关键词，先匹配入侵再匹配违规外联——因为
    "Proxy_Tool_ZeroTier..." 这种名字本身就是违规外联，而
    "Exploit_..." 里也可能带 Proxy 字样，入侵优先级更高。

    方向也要看：同一个"隧道"签名，含义完全相反。
      出向（校内 → 校外）  校内的人在连梯子/穿透工具 → 违规外联
      入向（校外 → 校内）  外面的人在往校内打隧道   → 入侵
    所以入向的隧道类一律按入侵算，否则外部打进来的 Chisel 会被当成"学生用梯子"
    排到队尾。
    """
    name = str(attack_name or "").lower()
    if not name:
        return "other"
    for category, keywords in config.EVENT_CATEGORIES:
        for keyword in keywords:
            if keyword.lower() in name:
                if category == "misuse" and str(direction or "").upper() == "INBOUND":
                    return "intrusion"
                return category
    return "other"


def category_label(category: Any) -> str:
    return config.CATEGORY_LABELS.get(str(category or "other"), "其他")


# --------------------------------------------------------------------------
# NAT 映射
# --------------------------------------------------------------------------
def natlog_flow_summary(ips: list[str], t0: Any, t1: Any, limit: int = 5000,
                        windows: list[tuple[str, str, str]] | None = None) -> list[list[str]]:
    """nat_logs 侧的外联目的汇总，行结构与 analyze_outbound 里 iwan_flow 那段一致：
    [dst, dport, count, tx, rx, secs, country]。

    nat_logs 没有 duration / dst_country 字段，这两列留空——宁可空着，
    也不要拿 0 和"未知"混进去。

    windows 给定时按「每个地址自己的归属时段」分段查，不用整个窗口：内网地址会在
    用户之间回收，按整窗查会把后来接手的人的流量算进来。
    """
    clean = [check_ip(i) for i in (ips or []) if i]
    if not clean:
        return []
    if windows:
        where = " OR ".join(
            f"(source_address = toIPv4('{check_ip(ip)}') "
            f"AND timestamp BETWEEN '{fmt(parse_ts(s))}' AND '{fmt(parse_ts(e))}')"
            for ip, s, e in windows
        )
    else:
        ip_list = ",".join(f"toIPv4('{i}')" for i in clean)
        where = (f"source_address IN ({ip_list}) "
                 f"AND timestamp BETWEEN '{fmt(parse_ts(t0))}' AND '{fmt(parse_ts(t1))}'")
    rows = ch_soft(
        f"""
        SELECT toString(destination_address) AS dst, toString(destination_port) AS dport,
               count() AS c, sum(sent_bytes) AS tx, sum(received_bytes) AS rx
        FROM logs_db.nat_logs
        WHERE {where}
        GROUP BY dst, dport
        ORDER BY c DESC
        LIMIT {limit}
        FORMAT TSV
        """
    )
    out: list[list[str]] = []
    for r in rows:
        if len(r) < 5:
            continue
        out.append([r[0], r[1], int(r[2] or 0), int(r[3] or 0), int(r[4] or 0), 0, ""])
    return out


def resolve_nat_pairs(
    cgnat_ip: str, t0: Any, t1: Any, limit: int = 8000
) -> list[dict[str, Any]]:
    """正向映射：CGNAT(100.64.x) → 公网 (nat_ip, nat_port) 对。

    关联键必须是 (nat_ip, nat_port)：flow_logs 记录的是 nat_port，
    不是用户的原始端口。只返回端口/地址非零的干净记录。
    """
    rows = ch_soft(
        f"""
        SELECT toString(nat_ip) AS pub, nat_port, min(start_time) AS first_seen,
               max(start_time) AS last_seen, count() AS c
        FROM logs_db.iwan_flow
        WHERE src_ip = toIPv4('{cgnat_ip}')
          AND start_time BETWEEN '{fmt(parse_ts(t0))}' AND '{fmt(parse_ts(t1))}'
          AND nat_ip != 0 AND nat_port != 0
        GROUP BY pub, nat_port
        ORDER BY c DESC
        LIMIT {limit}
        FORMAT TSV
        """
    )
    out = {
        (r[0], int(r[1])): {"nat_ip": r[0], "nat_port": int(r[1]),
                            "first": r[2], "last": r[3], "flows": int(r[4])}
        for r in rows if len(r) >= 5
    }

    # nat_logs 覆盖另一批 NAT 设备（eduroam 出口 210.45.118.x、线路出口 218.22.21.x）。
    # 不并进来，这些用户的正向映射就是空的，报告里"NAT 还原链路 / 外联画像"全变成"未取到"。
    for r in natlog_pairs(cgnat_ip, t0, t1, limit=limit):
        key = (r["nat_ip"], r["nat_port"])
        prev = out.get(key)
        if prev is None:
            out[key] = r
        else:
            prev["flows"] += r["flows"]
            prev["first"] = min(prev["first"], r["first"])
            prev["last"] = max(prev["last"], r["last"])
    return sorted(out.values(), key=lambda x: -x["flows"])[:limit]


def natlog_pairs(cgnat_ip: str, t0: Any, t1: Any, limit: int = 8000) -> list[dict[str, Any]]:
    """nat_logs 侧的正向映射：内网地址 → (nat_address, nat_port)。

    与 iwan_flow 的区别：iwan_flow 的 nat_ip 只有 CGNAT 那台设备的出口，
    nat_logs 里才有 210.45.118.x（eduroam）和 218.22.21.x（线路）这些出口。
    两边字段名不同，但语义一致，合并后调用方不用区分。
    """
    rows = ch_soft(
        f"""
        SELECT toString(nat_address) AS pub, nat_port, min(timestamp) AS first_seen,
               max(timestamp) AS last_seen, count() AS c
        FROM logs_db.nat_logs
        WHERE source_address = toIPv4('{check_ip(cgnat_ip)}')
          AND timestamp BETWEEN '{fmt(parse_ts(t0))}' AND '{fmt(parse_ts(t1))}'
          AND nat_address != 0 AND nat_port != 0
        GROUP BY pub, nat_port
        ORDER BY c DESC
        LIMIT {limit}
        FORMAT TSV
        """
    )
    return [
        {
            "nat_ip": r[0],
            "nat_port": int(r[1]),
            "first": r[2],
            "last": r[3],
            "flows": int(r[4]),
        }
        for r in rows
        if len(r) >= 5
    ]


def natlog_atoms(
    public_ip: str, port: Any, at: Any, dest_ip: str | None = None,
    dest_port: Any = None,
    window_sec: int | None = None, limit: int = 8,
) -> list[dict[str, Any]]:
    """`nat_logs` 侧的 NAT 候选，返回结构与 nat_atoms 一致。

    为什么需要第二套：`iwan_flow` 只覆盖 CGNAT 那一台设备（出口 222.195.81.x），
    eduroam 的出口 `210.45.118.x` 和线路出口 `218.22.21.x` 只在 `nat_logs` 里。
    没有这一路，这些出口的告警永远停在"未归属"。

    `nat_logs` 按 (nat_address, nat_destination_address, nat_destination_port, nat_port)
    排序，所以带 nat_address + nat_port 的查询只扫当天分区，很快。
    端口会被回收，必须用「目的地址+目的端口」兜住，否则会认到别人头上。
    """
    window_sec = window_sec or config.NAT_MATCH_MAX_GAP
    moment = parse_ts(at)
    lo = fmt(moment - timedelta(seconds=window_sec))
    hi = fmt(moment + timedelta(seconds=window_sec))
    port_cond = ""
    if port not in (None, "", 0, "0"):
        port_cond = f" AND nat_port = {int(port)}"
    dest_cond = (f" AND destination_address = toIPv4('{check_ip(dest_ip)}')"
                 if dest_ip else "")
    # 目的端口是五元组的最后一维：端口会被回收，"port 59531 上有 13 个人"
    # 是常态（实测 10 分钟 13 条不同源），只有连目的端口一起对上才是那个人。
    if dest_port not in (None, "", 0, "0"):
        dest_cond += f" AND destination_port = {int(dest_port)}"
    snapshot = CURRENT_EVIDENCE.get()
    rows = snapshot.reverse("edge", public_ip, port, moment, lo, hi, dest_ip, dest_port, limit) if snapshot else None
    if rows is None:
        rows = ch_soft(f"""
        SELECT toString(source_address) AS host,
               min(abs(dateDiff('second', timestamp, toDateTime('{fmt(moment)}')))) AS gap,
               count() AS c
        FROM logs_db.nat_logs
        WHERE nat_address = toIPv4('{check_ip(public_ip)}')
          AND timestamp BETWEEN '{lo}' AND '{hi}'
          {port_cond} {dest_cond}
        GROUP BY host
        ORDER BY gap ASC, c DESC
        LIMIT {limit}
        FORMAT TSV
        """
    )
    out: list[dict[str, Any]] = []
    for r in rows:
        if len(r) < 3:
            continue
        try:
            out.append({"cgnat_ip": r[0], "gap_sec": int(r[1]), "flows": int(r[2]),
                        "source": "nat_logs"})
        except (TypeError, ValueError):
            continue
    return out


def nat_atoms(
    public_ip: str, port: Any, at: Any, dest_ip: str | None = None,
    dest_port: Any = None,
    window_sec: int | None = None, limit: int = 8,
) -> list[dict[str, Any]]:
    """行级 NAT 候选：每条流记录算一条，按「离告警时刻的距离」排序。

    与 reverse_nat 的区别：reverse_nat 先把映射聚合成首末区间，区间会被同端口的
    其他人共用（ZeroTier 9993 上 4 个人同时"覆盖"告警时刻）。这里不聚合，
    直接用逐条记录算距离，才能分出"谁的那条记录离告警最近"。
    """
    window_sec = window_sec or config.NAT_MATCH_MAX_GAP
    moment = parse_ts(at)
    lo = fmt(moment - timedelta(seconds=window_sec))
    hi = fmt(moment + timedelta(seconds=window_sec))
    port_cond = ""
    if port not in (None, "", 0, "0"):
        port_cond = f" AND nat_port = {int(port)}"
    dest_cond = f" AND toString(dest_ip) = '{check_ip(dest_ip)}'" if dest_ip else ""
    if dest_port not in (None, "", 0, "0"):
        dest_cond += f" AND dest_port = {int(dest_port)}"
    snapshot = CURRENT_EVIDENCE.get()
    rows = snapshot.reverse("iwan", public_ip, port, moment, lo, hi, dest_ip, dest_port, limit) if snapshot else None
    if rows is None:
        rows = ch_soft(f"""
        SELECT toString(src_ip) AS host,
               min(abs(dateDiff('second', start_time, toDateTime('{fmt(moment)}')))) AS gap,
               count() AS c,
               anyIf(account, account != '') AS acct,
               uniqExactIf(account, account != '') AS accts,
               countIf(start_time <= toDateTime('{fmt(moment)}')
                       AND end_time >= toDateTime('{fmt(moment)}')) AS covers
        FROM logs_db.iwan_flow
        WHERE nat_ip = toIPv4('{check_ip(public_ip)}')
          AND start_time BETWEEN '{lo}' AND '{hi}'
          {port_cond} {dest_cond}
        GROUP BY host
        ORDER BY gap ASC, c DESC
        LIMIT {limit}
        FORMAT TSV
        """
    )
    out: list[dict[str, Any]] = []
    for r in rows:
        if len(r) < 3:
            continue
        try:
            atom: dict[str, Any] = {"cgnat_ip": r[0], "gap_sec": int(r[1]),
                                    "flows": int(r[2]), "source": "iwan_flow"}
            # iWAN 网关的流记录自带 account 列：同一行就写着"这个出口端口这一刻是谁的"。
            # 这部分用户（10.10.x 地址池）不在认证库 host_histories 里，只有这里能查到人。
            # accts 是窗口内该地址出现过的不同账号数：只有恰好 1 个才敢用。
            if len(r) >= 6:
                atom["account"] = (r[3] or "").strip()
                atom["account_count"] = int(r[4] or 0)
                atom["covers"] = int(r[5] or 0)
            out.append(atom)
        except (TypeError, ValueError):
            continue

    # 两个流表覆盖不同的 NAT 设备，取并集；同一内网地址保留更近的那条
    merged: dict[str, dict[str, Any]] = {a["cgnat_ip"]: a for a in out}
    for atom in natlog_atoms(public_ip, port, at, dest_ip=dest_ip,
                             dest_port=dest_port,
                             window_sec=window_sec, limit=limit):
        prev = merged.get(atom["cgnat_ip"])
        if prev is None or atom["gap_sec"] < prev["gap_sec"]:
            # nat_logs 没有账号列：替换时别把 iWAN 那边查到的账号丢掉。
            if prev and prev.get("account") and not atom.get("account"):
                for k in ("account", "account_count", "covers"):
                    if k in prev:
                        atom[k] = prev[k]
            merged[atom["cgnat_ip"]] = atom
    return sorted(merged.values(), key=lambda x: (x["gap_sec"], -x.get("flows", 0)))[:limit]


def nearest_owners(
    public_ip: str, port: Any, at: Any, hours: float = 6,
    dest_ip: str | None = None, limit: int = 10,
) -> list[dict[str, Any]]:
    """按「离告警时刻最近的那条流记录」给候选排序。

    为什么需要它：reverse_nat 用的是聚合后的"映射区间"，而 ZeroTier 这类固定端口
    会让多个人同时共用同一个 (公网IP, 端口, 目的地址)——区间全部覆盖告警时刻，
    光看区间分不出谁是谁。但流记录是逐条的：真正触发告警的那台机器的记录
    通常离告警只有几秒，其他人的 keepalive 差几十秒到几分钟。

    Returns: [{"cgnat_ip", "gap_sec", "flows"}]，按 gap 升序。
    """
    moment = parse_ts(at)
    lo, hi = fmt(moment - timedelta(hours=hours)), fmt(moment + timedelta(hours=hours))
    port_cond = ""
    if port not in (None, "", 0, "0"):
        port_cond = f" AND nat_port = {int(port)}"
    dest_cond = f" AND toString(dest_ip) = '{check_ip(dest_ip)}'" if dest_ip else ""
    rows = ch_soft(
        f"""
        SELECT toString(src_ip) AS host,
               min(abs(dateDiff('second', start_time, toDateTime('{fmt(moment)}')))) AS gap,
               count() AS c
        FROM logs_db.iwan_flow
        WHERE nat_ip = toIPv4('{check_ip(public_ip)}')
          AND start_time BETWEEN '{lo}' AND '{hi}'
          {port_cond} {dest_cond}
        GROUP BY host
        ORDER BY gap ASC, c DESC
        LIMIT {limit}
        FORMAT TSV
        """
    )
    out = []
    for r in rows:
        if len(r) < 3:
            continue
        try:
            out.append({"cgnat_ip": r[0], "gap_sec": int(r[1]), "flows": int(r[2])})
        except (TypeError, ValueError):
            continue
    return out


def reverse_nat(
    public_ip: str, port: Any, t0: Any, t1: Any, limit: int = 30, at: Any = None
) -> list[dict[str, Any]]:
    """反向映射：公网 (nat_ip, nat_port) → CGNAT 源地址。

    这是出向告警定位真实用户的必经一跳。

    注意：同一个 (公网IP, 端口) 在窗口内会被不同用户先后占用（例如 ZeroTier
    固定用 9993，全楼用户都是 9993→9993），因此必须按「与告警时刻的时间接近度」
    排序，只看会话数会把别人的映射排到第一位。传入 at 即可启用该排序。
    """
    port_cond = ""
    if port not in (None, "", 0, "0"):
        port_cond = f" AND nat_port = {int(port)}"
    rows = ch_soft(
        f"""
        SELECT toString(src_ip) AS cgnat, src_port, nat_port,
               min(start_time) AS first_seen, max(start_time) AS last_seen, count() AS c
        FROM logs_db.iwan_flow
        WHERE nat_ip = toIPv4('{public_ip}')
          AND start_time BETWEEN '{fmt(parse_ts(t0))}' AND '{fmt(parse_ts(t1))}'
          AND nat_ip != 0 AND nat_port != 0
          {port_cond}
        GROUP BY cgnat, src_port, nat_port
        ORDER BY c DESC
        LIMIT {limit}
        FORMAT TSV
        """
    )
    out = [
        {
            "cgnat_ip": r[0],
            "src_port": int(r[1]),
            "nat_port": int(r[2]),
            "first": r[3],
            "last": r[4],
            "flows": int(r[5]),
        }
        for r in rows
        if len(r) >= 6
    ]
    if at is not None and out:
        moment = parse_ts(at)

        def distance(item: dict[str, Any]) -> float:
            """映射区间端点与告警时刻的最短距离。0 表示告警时刻落在区间内。

            区间是「这条映射第一次/最后一次出现在流表里」，不代表用户只在这段时间上网，
            所以端点外一点点也可能是同一个人（告警生成有延迟）。
            """
            first, last = parse_ts(item["first"]), parse_ts(item["last"])
            if first <= moment <= last:
                return 0.0
            return min(abs((moment - first).total_seconds()), abs((moment - last).total_seconds()))

        for item in out:
            offset = int(distance(item))
            item["offset_sec"] = offset
            if offset == 0:
                item["time_class"] = "覆盖告警时刻"
            elif offset <= config.NAT_MATCH_TOLERANCE:
                item["time_class"] = f"相差 {offset} 秒（容差内，视为同一时刻）"
            elif offset <= config.NAT_MATCH_MAX_GAP:
                item["time_class"] = f"相差 {offset} 秒（超出容差但仍是最近候选）"
            else:
                item["time_class"] = f"相差 {offset} 秒（超出可接受偏差）"
        out.sort(key=lambda x: (x["offset_sec"], -x["flows"]))
    return out


# --------------------------------------------------------------------------
# 并发取证据与批内 Single-Flight 记忆化缓存（线程安全 + 单元测试桩自动隔离）
# --------------------------------------------------------------------------
_MEMO_LOCK = threading.Lock()
_MEMO: dict[tuple, tuple[float, Any]] = {}
_MEMO_INFLIGHT: dict[tuple, list[Any]] = {}   # full_key -> [threading.Event, ok_bool, value_or_exc]
_MEMO_MAX = 60000
_MEMO_TTL = 900.0
_MEMO_STATS: dict[str, int] = {"hits": 0, "misses": 0, "dedup_waits": 0}


def _ts_bucket(val: Any, bucket_sec: int) -> int:
    """将任意时间对象或时间字符串量化为固定秒数的整数时间桶，消除相邻几秒告警的缓存碎片化。"""
    if val is None or bucket_sec <= 0:
        return 0
    try:
        dt = parse_ts(val)
        return int(dt.timestamp()) // int(bucket_sec)
    except Exception:  # noqa: BLE001
        return hash(str(val))


_FN_TOKENS: weakref.WeakKeyDictionary[Any, int] = weakref.WeakKeyDictionary()
_FN_TOKEN_SEQ = 0
_FN_TOKEN_LOCK = threading.Lock()


def _fn_token(fn: Any) -> int:
    """为每个可调用对象分配单调递增唯一令牌（解决 CPython 匿名 lambda 释放后内存地址复用导致的 id() ABA 碰撞）。"""
    global _FN_TOKEN_SEQ
    if fn is None:
        return 0
    tok = _FN_TOKENS.get(fn)
    if tok is not None:
        return tok
    with _FN_TOKEN_LOCK:
        tok = _FN_TOKENS.get(fn)
        if tok is None:
            _FN_TOKEN_SEQ += 1
            tok = _FN_TOKEN_SEQ
            try:
                _FN_TOKENS[fn] = tok
            except TypeError:
                return id(fn)
        return tok


def _mock_signature() -> tuple[Any, ...]:
    """捕获底层探针函数的单调唯一令牌：生产期恒定不变（零开销共享缓存），单测替换 lambda 时 100% 隔离。"""
    g = globals()
    return (
        _fn_token(ch), _fn_token(ch_soft), _fn_token(ch2), _fn_token(ch2_soft), _fn_token(ch2_probe),
        _fn_token(maria), _fn_token(maria_soft),
        _fn_token(g.get("device_ledger")),
        _fn_token(g.get("nat_atoms")),
        _fn_token(g.get("identity_by_ip")),
        _fn_token(g.get("appears_as_nat_carrier")),
        _fn_token(g.get("is_nat_egress")),
        _fn_token(g.get("is_nat_middle")),
        _fn_token(g.get("wlan_crosscheck")),
        _fn_token(g.get("wired_crosscheck")),
        bool(getattr(config, "DEVICE_DB", True)),
    )


def clear_caches() -> None:
    """清空全部进程内查询记忆化缓存与台账缓存（跨日切换或压测重置时调用）。"""
    global _NETDEV_DIR_CACHE
    with _MEMO_LOCK:
        _MEMO.clear()
        _MEMO_STATS["hits"] = 0
        _MEMO_STATS["misses"] = 0
        _MEMO_STATS["dedup_waits"] = 0
    _LEDGER_CACHE.clear()
    with _NETDEV_DIR_LOCK:
        _NETDEV_DIR_CACHE = None


def cache_stats() -> dict[str, int]:
    with _MEMO_LOCK:
        return {
            "entries": len(_MEMO),
            "hits": _MEMO_STATS["hits"],
            "misses": _MEMO_STATS["misses"],
            "dedup_waits": _MEMO_STATS["dedup_waits"],
        }


def pmap(fns: list, workers: int = 8) -> list:
    """并发执行一组无参函数，按原顺序返回结果。"""
    from concurrent.futures import ThreadPoolExecutor

    if not fns:
        return []
    if len(fns) == 1:
        try:
            return [fns[0]()]
        except Exception:  # noqa: BLE001
            return [None]
    out: list = [None] * len(fns)
    with ThreadPoolExecutor(max_workers=min(workers, len(fns))) as pool:
        futures = [pool.submit(copy_context().run, fn) for fn in fns]
        for idx, fut in enumerate(futures):
            try:
                out[idx] = fut.result()
            except Exception:  # noqa: BLE001
                out[idx] = None
    return out


def memo(
    key: tuple,
    fn,
    *,
    ttl: float | None = None,
    cache_none: bool = True,
    cache_predicate=None,
    copy_result: bool = False,
):
    """线程安全且支持并发 Single-Flight 合并的进程内查询缓存。

    - 多 Worker 线程在同一时刻查询同一个未缓存键时，只向数据库发 1 次请求，其余线程等待共享结果；
    - `cache_none=False` 或 `cache_predicate(val)==False` 时拒绝缓存异常/故障态（Fail-Closed）；
    - `copy_result=True` 时对可变字典/列表做深拷贝隔离，防止调用方原地修改污染缓存。
    """
    snapshot = CURRENT_EVIDENCE.get()
    full_key = (_mock_signature(), snapshot.token if snapshot else None, key)
    active_set = getattr(_LOCAL, "memo_active", None)
    if active_set is None:
        active_set = set()
        _LOCAL.memo_active = active_set
    # 防止同线程同键递归死锁
    if full_key in active_set:
        val = fn()
        return copy.deepcopy(val) if copy_result else val

    now_ts = time.time()
    wait_slot: list[Any] | None = None
    is_leader = False

    with _MEMO_LOCK:
        hit = _MEMO.get(full_key)
        if hit is not None and now_ts < hit[0]:
            _MEMO_STATS["hits"] += 1
            return copy.deepcopy(hit[1]) if copy_result else hit[1]
        inflight = _MEMO_INFLIGHT.get(full_key)
        if inflight is not None:
            _MEMO_STATS["dedup_waits"] += 1
            wait_slot = inflight
        else:
            _MEMO_STATS["misses"] += 1
            wait_slot = [threading.Event(), False, None]
            _MEMO_INFLIGHT[full_key] = wait_slot
            is_leader = True

    if not is_leader:
        assert wait_slot is not None
        wait_slot[0].wait(timeout=120.0)
        if wait_slot[1]:
            return copy.deepcopy(wait_slot[2]) if copy_result else wait_slot[2]
        val = fn()
        return copy.deepcopy(val) if copy_result else val

    eff_ttl = float(ttl if ttl is not None else getattr(config, "BATCH_MEMO_TTL", _MEMO_TTL))
    active_set.add(full_key)
    try:
        value = fn()
        should_store = (value is not None or cache_none) and (
            cache_predicate is None or bool(cache_predicate(value))
        )
        with _MEMO_LOCK:
            if should_store:
                if len(_MEMO) >= _MEMO_MAX:
                    _MEMO.clear()
                _MEMO[full_key] = (time.time() + eff_ttl, copy.deepcopy(value) if copy_result else value)
            wait_slot[1] = True
            wait_slot[2] = value
            _MEMO_INFLIGHT.pop(full_key, None)
            wait_slot[0].set()
        return copy.deepcopy(value) if copy_result else value
    except BaseException:
        with _MEMO_LOCK:
            _MEMO_INFLIGHT.pop(full_key, None)
            wait_slot[0].set()
        raise
    finally:
        active_set.discard(full_key)


def nat_sharing(public_ip: str, t0: Any, t1: Any) -> int:
    """该公网 IP 在窗口内被多少个内网用户共用（12 小时窗口按 1 小时分桶缓存，消除同出口按秒碎片重复扫百亿流表）。"""
    return memo(
        ("sharing", public_ip, _ts_bucket(t0, 3600), _ts_bucket(t1, 3600)),
        lambda: _nat_sharing_uncached(public_ip, t0, t1),
    )


def _nat_sharing_uncached(public_ip: str, t0: Any, t1: Any) -> int:
    iwan, natlog = pmap([
        lambda: ch_scalar(
            f"""
            SELECT uniqExact(src_ip) FROM logs_db.iwan_flow
            WHERE nat_ip = toIPv4('{check_ip(public_ip)}')
              AND start_time BETWEEN '{fmt(parse_ts(t0))}' AND '{fmt(parse_ts(t1))}'
            FORMAT TSV
            """,
            default="0",
        ),
        lambda: ch_scalar(
            f"""
            SELECT uniqExact(source_address) FROM logs_db.nat_logs
            WHERE nat_address = toIPv4('{check_ip(public_ip)}')
              AND timestamp BETWEEN '{fmt(parse_ts(t0))}' AND '{fmt(parse_ts(t1))}'
            FORMAT TSV
            """,
            default="0",
        ),
    ])
    return max(int(iwan or 0), int(natlog or 0))


# --------------------------------------------------------------------------
# 身份定位
# --------------------------------------------------------------------------
def appears_as_nat_carrier(ip: str, t0: Any, t1: Any) -> bool | None:
    """这个校内公网地址在窗口内是否充当过 NAT 出口。

    出现过 → True（是出口，找不到账号说明端口映射老化）；
    确实没出现过 → False（不是 CGNAT 出口；它究竟是固定设备还是固定 IP
    终端，这一路判不了——两者都不经过 NAT，要看 ARP/端口或认证记录）；
    查不清 → None。

    绝不能把"查询失败"当成"不是出口"。出向事件里的 src_ip 是校园公网出口，
    一个出口后面挂着几十到几百个 NAT 端口，也就是几十到几百个人。一旦把出口
    误判成独立服务器，上层就会按 IP 把同一出口下别人的告警一起标成已处理。
    宁可返回 None 让上层保守处理，也不要猜一个 False 出来。
    """
    return memo(
        ("carrier", ip, _ts_bucket(t0, 3600), _ts_bucket(t1, 3600)),
        lambda: _carrier_uncached(ip, t0, t1),
        cache_none=False,
    )


def _carrier_uncached(ip: str, t0: Any, t1: Any) -> bool | None:
    snapshot = CURRENT_EVIDENCE.get()
    if snapshot and snapshot.carrier(ip, t0, t1):
        return True
    # 两张流表都要看。只查 iwan_flow 会把 210.45.118.x（eduroam 出口）
    # 判成"不是出口"，上层就会按 IP 把整条出口下别人的告警一起标成已处理。
    #
    # 这里只问"有没有"，不问"有多少"：写成 count() 的话 ClickHouse 会把整个
    # 48 小时区间数完再被 LIMIT 1 扔掉；换成 SELECT 1 命中第一行就停。
    def probe(table: str, addr_field: str, time_field: str) -> bool:
        rows = ch(
            f"""
            SELECT 1 FROM logs_db.{table}
            WHERE {addr_field} = toIPv4('{check_ip(ip)}')
              AND {time_field} BETWEEN '{fmt(parse_ts(t0))}' AND '{fmt(parse_ts(t1))}'
              AND nat_port != 0
            LIMIT 1
            FORMAT TSV
            """
        )
        return bool(rows)

    try:
        iwan, natlog = pmap([
            lambda: probe("iwan_flow", "nat_ip", "start_time"),
            lambda: probe("nat_logs", "nat_address", "timestamp"),
        ])
    except CHError:
        return None
    if iwan is None and natlog is None:
        return None          # 两路都挂了：查不清，不能当成"不是出口"
    return bool(iwan) or bool(natlog)


def _empty_identity(ip: str) -> dict[str, Any]:
    return {
        "ip": ip,
        "username": None,
        "mac": None,
        "switch": None,
        "port": None,
        "vlan": None,
        "ac": None,
        "ap": None,
        "source": None,
        "direct": False,
        # 同一时刻多个账号都覆盖这个地址时记在这里（固定 IP 被多人共用）
        "ambiguous_accounts": [],
    }


def _strip_marker(value: str) -> str:
    """去掉交换机名字里自带的「（非直连）」标注，避免在报告里重复出现。"""
    return value.replace("（非直连）", "").replace("(非直连)", "").strip()


def identity_by_ip(ip: str, t0: Any, t1: Any, at: Any = None,
                   tol: int | None = None) -> dict[str, Any] | None:
    """直接在认证库里按 IP 定位账号 / MAC / 物理位置。

    数据来源：无线认证日志 + 有线历史（host_histories）+ 在线映射（wlt_maps），
    三者都查、按优先级合并；物理位置优先用无线 AP（能定位到房间），
    没有 AP 时才退回交换机端口，并区分「直连」与「非直连」。

    Args:
        at: 只有「会话时间段真正覆盖这个时刻」的记录才算数。
            认证日志是事件式的（登录/漫游/下线才写一条），用"时刻附近 ±5 分钟"
            去找，会漏掉在线几小时但中间没有事件的设备；用整个 12 小时窗口又太宽，
            会把几小时前用过这个地址的人算成现在这个人。
            正解是拿会话的 start~last 区间去包住该时刻。
        tol: 只有「时间点」没有区间的记录（无线 syslog）允许的偏差，默认用
            config.NAT_MATCH_TOLERANCE。

    同一次跑批里，同一个 (地址, 时刻) 会被反复问：NAT 候选在 5 秒到最大容差
    的每一级窗口上都会再查一次认证库，而认证库回答的是历史数据，跑批期间不会变。
    这里记住结果（返回浅拷贝，避免调用方改了字典影响下一次），一次报告里
    十几次重复查询就只剩第一次真的走数据库。
    """
    t0s, t1s = fmt(parse_ts(t0)), fmt(parse_ts(t1))
    ats = fmt(parse_ts(at)) if at is not None else ""
    err_before = len(_error_bag())

    def _calc():
        return _identity_by_ip_uncached(ip, t0s, t1s, at=(ats or None), tol=tol)

    return memo(
        ("ident", ip, t0s, t1s, ats, tol),
        _calc,
        cache_predicate=lambda _v: len(_error_bag()) == err_before,
        copy_result=True,
    )


def _wireless_owner(rows: list[Any], at: Any, span: int, tolerance: int) -> list[tuple[str, str]]:
    """在稀疏的无线日志里判断「这一刻这个地址是谁在用」。

    无线 syslog 是周期上报的（实测某账号 720 秒一条），不是登录/下线事件。
    只按「±容差内有没有一条记录」判在线，会把一直在线的人判成"那一刻没会话"
    ——上游于是退到同一端口上的下一个候选，把告警指到另一个人头上。
    这里改成按会话拼接：同一账号相邻两条记录间隔不超过 span 就算同一次在线，
    告警时刻落在区间内即算在线。

    返回覆盖该时刻的 [(账号, MAC)]；多个人同时覆盖时调用方应当不采信。
    """
    at_ts = parse_ts(at)
    by_user: dict[str, list[tuple[Any, str]]] = {}
    for row in rows or []:
        if len(row) < 3 or not row[0]:
            continue
        try:
            ts = parse_ts(row[2])
        except (ValueError, TypeError):
            continue
        by_user.setdefault(str(row[0]), []).append((ts, row[1] or ""))
    hits: list[tuple[str, str]] = []
    for user, items in by_user.items():
        items.sort(key=lambda x: x[0])
        covered = any(abs((ts - at_ts).total_seconds()) <= tolerance for ts, _ in items)
        if not covered:
            for (t0_, _), (t1_, _) in zip(items, items[1:]):
                if t0_ <= at_ts <= t1_ and (t1_ - t0_).total_seconds() <= span:
                    covered = True
                    break
        if covered:
            mac = min(items, key=lambda x: abs((x[0] - at_ts).total_seconds()))[1]
            hits.append((user, mac))
    return hits


def _identity_by_ip_uncached(ip: str, t0: Any, t1: Any, at: Any = None,
                             tol: int | None = None) -> dict[str, Any] | None:
    info = _empty_identity(ip)
    t0s, t1s = fmt(parse_ts(t0)), fmt(parse_ts(t1))
    ats = fmt(parse_ts(at)) if at is not None else None
    tolerance = config.NAT_MATCH_TOLERANCE if tol is None else int(tol)
    stitch = int(getattr(config, "WIRELESS_SESSION_GAP", 1500))
    snapshot = CURRENT_EVIDENCE.get()
    cover, start = (ats, ats) if ats else (t1s, t0s)

    def _history(cur):
        # 有 at 时要求会话区间包住该时刻；否则退回"区间与窗口有交集"。
        # 取多行再挑：认证库里有 username 为空的历史行（未认证/认证中），
        # 它们的 last_time 往往更晚，只取一行会把真正的账号盖掉。
        cur.execute(
            """
            SELECT username, mac, ac, ap, status FROM host_histories
            WHERE ipv4 = %s AND start_time <= %s AND last_time >= %s
            ORDER BY last_time DESC LIMIT 8
            """,
            (ip, cover, start),
        )
        return cur.fetchall()

    # 有线历史、无线 syslog、交换机侧位置这三路互不依赖，并发问；
    # 之前是串着问，每条 0.3 秒，一份报告里要问十几次。
    if ats:
        # 窗口要盖住"上一条 + 下一条"记录，才能判断这个时刻是否落在一次会话中间
        span = max(tolerance, stitch)
        w0 = fmt(parse_ts(at) - timedelta(seconds=span))
        w1 = fmt(parse_ts(at) + timedelta(seconds=span))
    else:
        w0, w1 = t0s, t1s

    def _wlan():
        # 取原始记录而不是"最近一条"：判断在线要拿前后两条记录拼区间，
        # 只看一条等于又退回点匹配。
        rows = snapshot.wireless(ip, w0, w1) if snapshot else None
        if rows is not None:
            return rows
        return ch_soft(
            sql=f"""
            SELECT username, user_mac, toString(timestamp)
            FROM logs_db.syslog_wlan_data
            WHERE user_ip = toIPv4('{ip}')
              AND username != ''
              AND timestamp BETWEEN '{w0}' AND '{w1}'
            ORDER BY timestamp
            LIMIT 500
            FORMAT TSV
            """
        )

    def _location_row():
        def _location(cur):
            cur.execute(
                """
                SELECT mac, switch_host, port, vlan, nearest FROM lan_statuses
                WHERE ip = %s AND mac IS NOT NULL AND mac != ''
                ORDER BY nearest DESC, last_time DESC LIMIT 1
                """,
                (ip,),
            )
            return cur.fetchone()
        return maria_soft(_location)

    def _history_rows():
        rows = snapshot.history(ip, start, cover) if snapshot else None
        return rows if rows is not None else maria_soft(_history) or []

    hist_rows, rows, loc_row = pmap([
        _history_rows,
        _wlan,
        _location_row,
    ], workers=3)
    hist_rows = hist_rows or []
    rows = rows or []
    # 同一个固定 IP 可能被多人轮流用。_history 只返回「会话区间包住告警时刻」的行，
    # 所以这里的每一行都是当时在线的候选人。两个以上不同账号同时在线时，挑任何一个
    # 都可能把别人写进报告——不猜，标成账号不唯一，让下游按未归属处理。
    _placeholder = ("N/A", "N\\A", "NONE", "NULL", "-", "UNKNOWN")

    def _clean_user(val: Any) -> str | None:
        s = str(val or "").strip()
        if not s or s.upper() in _placeholder:
            return None
        return s

    def _named(row):
        return bool(row and _clean_user(row[0]) is not None)

    owners = {_clean_user(r[0]) for r in hist_rows if _named(r)} - {None}
    if len(owners) > 1:
        info["ambiguous_accounts"] = sorted(owners)
        hist = None
    else:
        # 优先取真有账号的那一行：占位符（N/A）的 last_time 往往更晚，
        # 只按时间取会把真正的账号盖掉，把本来能定到人的事件推去走设备侧。
        hist = next((r for r in hist_rows if _named(r)),
                    (hist_rows[0] if hist_rows else None))
    if hist:
        info["username"] = _clean_user(hist[0])
        info["mac"] = hist[1] or None
        info["ac"] = hist[2]
        info["ap"] = hist[3]
        info["source"] = "host_histories"

    if rows:
        clean_rows = [[_clean_user(r[0]), *r[1:]] for r in rows if len(r) >= 3 and _clean_user(r[0])]
        if clean_rows:
            if ats:
                cover = _wireless_owner(clean_rows, ats, stitch, tolerance)
                users = {u for u, _ in cover}
                if len(users) == 1:
                    user, mac = cover[0]
                    info["username"] = info["username"] or user
                    info["mac"] = info["mac"] or mac
                    info["source"] = info["source"] or "wlan"
                # 多个人同时被拼成"在线"：说明这段日志判不出唯一归属，不填（fail-closed）
            elif not info["ambiguous_accounts"]:
                # 没给告警时刻：取窗口内最近的一条（查询按时间升序，最后一条最新）
                last = clean_rows[-1]
                info["username"] = info["username"] or (last[0] or None)
                info["mac"] = info["mac"] or (last[1] or None)
                info["source"] = info["source"] or "wlan"

    if not info["username"] and not info["ambiguous_accounts"]:
        # 在线状态表：优先查实时更新的 host_statuses（25 万在线会话，含 ipv6/apmac/port），再回退 wlt_maps
        cover = ats or t1s
        start = ats or t0s

        def _online(cur):
            cur.execute(
                """
                SELECT username, mac, ac, ap, apmac, ipv6, port FROM host_statuses
                WHERE deleted_at IS NULL AND ipv4 = %s AND start_time <= %s AND last_time >= %s
                ORDER BY last_time DESC LIMIT 8
                """,
                (ip, cover, start),
            )
            hs = cur.fetchall()
            cur.execute(
                """
                SELECT username, mac FROM wlt_maps
                WHERE ip = %s AND start_time <= %s AND last_update >= %s
                ORDER BY last_update DESC LIMIT 8
                """,
                (ip, cover, start),
            )
            wm = cur.fetchall()
            return hs, wm

        hs_rows, online = maria_soft(_online) or ([], [])
        hs_owners = {_clean_user(r[0]) for r in (hs_rows or []) if _named(r)} - {None}
        if len(hs_owners) > 1:
            info["ambiguous_accounts"] = sorted(hs_owners)
        elif hs_rows:
            hrow = next((r for r in hs_rows if _named(r)), hs_rows[0])
            hu = _clean_user(hrow[0])
            if hu and not (hu.lower().startswith("huawei-bras-") or "@nat" in hu.lower()):
                hex_hu = re.sub(r"[^0-9a-f]", "", hu.lower())
                if not (len(hex_hu) == 12 and len(re.sub(r"[:.-]", "", hu.lower())) == 12):
                    info["username"] = hu
                    info["source"] = "host_statuses"
            info["mac"] = info["mac"] or (hrow[1] or None)
            info["ac"] = info["ac"] or (hrow[2] or None)
            info["ap"] = info["ap"] or (hrow[3] or hrow[4] or None)
            if len(hrow) > 5 and hrow[5]:
                info["ipv6"] = str(hrow[5])

        if not info["username"] and not info["ambiguous_accounts"] and online:
            wm_owners = {_clean_user(r[0]) for r in online if _named(r)} - {None}
            if len(wm_owners) > 1:
                info["ambiguous_accounts"] = sorted(wm_owners)
            else:
                row = next((r for r in online if _named(r)), (online[0] if online else None))
                if row:
                    info["username"] = _clean_user(row[0])
                    info["mac"] = row[1] or info["mac"]
                    info["source"] = "wlt_maps"

    if loc_row:
        row = loc_row
        switch = row[1] or ""
        port = row[2] or ""
        # 核心交换机上带「非直连」标记的行是设备自身端口，不是终端接入点，
        # 这类行的 MAC 是交换机的，不能当作终端 MAC 使用。
        non_direct = ("非直连" in switch) or ("非直连" in port)
        if row[0]:
            info["mac"] = info["mac"] or row[0]
            if non_direct and not info.get("mac_source"):
                info["mac_from_switch"] = True
        info["switch"] = _strip_marker(switch) or None
        info["port"] = _strip_marker(port) or None
        info["vlan"] = row[3]
        info["direct"] = bool(row[4]) and not non_direct

    # ------------------------------------------------------------------
    # 高价值实时表补盲（当认证库 wlt_maps/lan_statuses 停更或 BRAS/无线心跳缺席时按需启用）：
    #   1) netdev.bras_user_info（4.4 亿行实时拨号快照）：补齐第 1 类动态 BRAS 公网地址及 CGNAT 拨号实名/MAC
    #   2) netdev.ac_client_info（5.59 亿行实时无线控制器快照）：补齐无线终端 MAC、楼宇楼层 AP 名、SSID 与主机名
    #   3) panalog_db.dnsquery_new（DPI 实时域名流）：补齐带 user_account / mac_address 的终端活跃线索
    # ------------------------------------------------------------------
    def _clean_person(val: Any, dev_mac: str = "") -> str | None:
        u = _clean_user(val)
        if not u:
            return None
        low_u = u.lower()
        # 过滤华为 BRAS 隧道域占位符（如 Huawei-BRAS-1-96.-...@nateduroam）与纯 MAC 伪账号
        if low_u.startswith("huawei-bras-") or "@nat" in low_u:
            return None
        hex_u = re.sub(r"[^0-9a-f]", "", low_u)
        if len(hex_u) == 12 and len(re.sub(r"[:.-]", "", low_u)) == 12:
            return None
        if dev_mac and hex_u == re.sub(r"[^0-9a-f]", "", dev_mac.lower()):
            return None
        return u

    # 仅在明确给定告警时刻 ats 且非共享/访客出口时，才按该时刻快照补查实时表（严禁在无 ats 时拿窗口右界 t1s 去查 6 小时后的持有人！）
    can_probe_live = bool(ats) and not is_shared_nat(ip, ats) and not is_guest_nat(ip)
    ref_moment = parse_ts(ats) if ats else None

    if can_probe_live and ref_moment and (not info["username"] or not info["mac"]) and not info["ambiguous_accounts"] and config.DEVICE_DB:
        # 1) BRAS 会话快照补盲
        b_lo = fmt(ref_moment - timedelta(minutes=30))
        b_hi = fmt(ref_moment + timedelta(minutes=30))
        b_rows = ch2_soft(
            f"""
            SELECT any(device_name) AS bname,
                   anyIf(value, path='username') AS u,
                   anyIf(value, path='mac_address') AS mac,
                   anyIf(value, path='interface') AS iface,
                   anyIf(value, path='vlan') AS vlan
            FROM netdev.bras_user_info
            WHERE collection_time BETWEEN '{b_lo}' AND '{b_hi}'
              AND (device_ip, key) IN (
                  SELECT device_ip, key FROM netdev.bras_user_info
                  WHERE collection_time BETWEEN '{b_lo}' AND '{b_hi}'
                    AND path = 'ip_address' AND value = '{ip}'
              )
            GROUP BY device_ip, key
            LIMIT 6
            FORMAT TSV
            """
        )
        if b_rows:
            b_users = {_clean_person(r[1], r[2]) for r in b_rows if len(r) >= 3} - {None}
            if len(b_users) > 1:
                info["ambiguous_accounts"] = sorted(b_users)
            else:
                b_user = next(iter(b_users), None)
                r0 = next(
                    (r for r in b_rows if len(r) >= 3 and _clean_person(r[1], r[2]) == b_user),
                    b_rows[0],
                )
                b_mac = re.sub(r"[^0-9a-fA-F]", "", r0[2] or "").lower() if len(r0) >= 3 else ""
                if b_user:
                    info["username"] = info["username"] or b_user
                    info["source"] = info["source"] or "bras_user_info"
                if len(b_mac) == 12:
                    info["mac"] = info["mac"] or b_mac
                if len(r0) >= 4 and r0[3] and not info["switch"]:
                    info["switch"] = r0[0] or "BRAS"
                    info["port"] = r0[3]
                    info["vlan"] = info["vlan"] or (r0[4] if len(r0) >= 5 else None)

    if can_probe_live and ref_moment and ((not info["ap"] and not info["switch"]) or (not info["username"] and not info["ambiguous_accounts"])):
        if config.DEVICE_DB:
            # 2) 无线 AC 在线终端表补盲（精确到楼栋楼层 AP，如 1-5F-AP1）
            ac_lo = fmt(ref_moment - timedelta(minutes=25))
            ac_hi = fmt(ref_moment + timedelta(minutes=25))
            ac_rows = ch2_soft(
                f"""
                SELECT key AS client_mac,
                       any(device_name) AS ac_dev,
                       anyIf(value, path='user_name') AS u,
                       anyIf(value, path='ap_name') AS ap,
                       anyIf(value, path='ssid') AS ssid,
                       anyIf(value, path='hostname') AS hname
                FROM netdev.ac_client_info
                WHERE collection_time BETWEEN '{ac_lo}' AND '{ac_hi}'
                  AND (device_ip, key) IN (
                      SELECT device_ip, key FROM netdev.ac_client_info
                      WHERE collection_time BETWEEN '{ac_lo}' AND '{ac_hi}'
                        AND path = 'ip_address' AND value = '{ip}'
                  )
                GROUP BY device_ip, key
                LIMIT 6
                FORMAT TSV
                """
            )
            if ac_rows:
                ac_users = {_clean_person(r[2], r[0]) for r in ac_rows if len(r) >= 3} - {None}
                if len(ac_users) > 1 and not info["username"]:
                    info["ambiguous_accounts"] = sorted(ac_users)
                else:
                    c_user = next(iter(ac_users), None)
                    a0 = next(
                        (r for r in ac_rows if len(r) >= 3 and _clean_person(r[2], r[0]) == c_user),
                        ac_rows[0],
                    )
                    c_mac = re.sub(r"[^0-9a-fA-F]", "", a0[0] or "").lower()
                    if c_user and not info["username"] and not info["ambiguous_accounts"]:
                        info["username"] = c_user
                        info["source"] = info["source"] or "ac_client_info"
                    if len(c_mac) == 12:
                        info["mac"] = info["mac"] or c_mac
                    if len(a0) >= 4 and a0[3] and not info["ap"]:
                        ssid_tag = f" ({a0[4]})" if len(a0) >= 5 and a0[4] else ""
                        host_tag = f" [主机:{a0[5]}]" if len(a0) >= 6 and a0[5] else ""
                        info["ap"] = f"{a0[3]}{ssid_tag}{host_tag}"
                        info["ac"] = info["ac"] or a0[1]

    if can_probe_live and ref_moment and not info["username"] and not info["ambiguous_accounts"]:
        # 3) DPI 实时 DNS 流实名补盲（窄窗口 ±10 分钟，单候选唯一才采信）
        d_lo = fmt(ref_moment - timedelta(minutes=10))
        d_hi = fmt(ref_moment + timedelta(minutes=10))
        d_rows = ch_soft(
            f"""
            SELECT user_account, any(mac_address), any(source_location), count() AS c
            FROM panalog_db.dnsquery_new
            WHERE collect_time BETWEEN '{d_lo}' AND '{d_hi}'
              AND source_address = toIPv4('{ip}')
              AND user_account != ''
            GROUP BY user_account
            ORDER BY c DESC
            LIMIT 4
            FORMAT TSV
            """
        )
        if d_rows:
            d_users = {_clean_person(r[0], r[1] if len(r) > 1 else "") for r in d_rows} - {None}
            if len(d_users) > 1:
                info["ambiguous_accounts"] = sorted(d_users)
            elif len(d_users) == 1:
                chosen_d = next(iter(d_users))
                info["username"] = chosen_d
                info["source"] = info["source"] or "panalog_dns"
                d0 = next(
                    (r for r in d_rows if _clean_person(r[0], r[1] if len(r) > 1 else "") == chosen_d),
                    d_rows[0],
                )
                d_mac = re.sub(r"[^0-9a-fA-F]", "", d0[1] or "").lower() if len(d0) > 1 else ""
                if len(d_mac) == 12:
                    info["mac"] = info["mac"] or d_mac
                if len(d0) > 2 and d0[2] and not info["ap"] and not info["switch"]:
                    info["ap"] = d0[2]

    if info["ap"]:
        info["ap"] = enrich_ap_display(info["ap"])
        info["location"] = info["ap"] if str(info["ap"]).startswith("无线") else f"无线 AP {info['ap']}"
    elif info["switch"] and info["direct"]:
        info["location"] = f"{info['switch']} / {info['port']}"
    elif info["switch"]:
        info["location"] = f"{info['switch']} / {info['port']}（设备侧接口）"
    else:
        info["location"] = None

    if not any((info["username"], info["mac"], info["switch"], info["ap"])):
        return None
    return info





def wired_crosscheck(ip: str, mac: str, at: Any, minutes: int = 60) -> dict[str, Any]:
    """正向验证（有线侧）：拿内网地址 + MAC 去交换机侧的 IP/MAC 绑定表核对。

    `lan_statuses` 是交换机侧采集的"这个地址现在挂在哪个 MAC / 哪个端口"，
    和认证库（RADIUS 计费）是两条独立链路。有线用户不进无线日志，但一定在这里。

    只作**正向证据**用：查到同 MAC 就算通过；查不到只表示没有该时段的快照，
    不当作失败（交换机覆盖不全，且 MAC 可能被多人共用，负向证据不可靠）。
    """
    key = re.sub(r"[^0-9a-fA-F]", "", str(mac or "")).lower()
    if len(key) != 12 or not ip:
        return {"checked": False, "mac_match": None, "rows": 0, "peers": []}
    t = parse_ts(at)
    a, b = fmt(t - timedelta(minutes=minutes)), fmt(t + timedelta(minutes=minutes))

    def _q(cur):
        cur.execute(
            """
            SELECT mac, switch_host, port, vlan, last_time FROM lan_statuses
            WHERE ip = %s AND last_time BETWEEN %s AND %s
            ORDER BY last_time DESC LIMIT 10
            """,
            (ip, a, b),
        )
        return cur.fetchall()

    rows = maria_soft(_q) or []
    if not rows:
        return {"checked": False, "mac_match": None, "rows": 0, "peers": []}
    macs = [str(r[0]).lower() for r in rows if r[0]]
    match = next((r for r in rows if str(r[0]).lower() == key), None)
    return {
        "checked": True,
        "mac_match": match is not None,
        "rows": len(rows),
        "peers": sorted({m for m in macs if m != key})[:5],
        "switch": match[1] if match else "",
        "port": match[2] if match else "",
        "vlan": match[3] if match else "",
    }

def wlan_crosscheck(ip: str, mac: str, at: Any, minutes: int = 60) -> dict[str, Any]:
    """正向验证：拿内网地址 + MAC，去无线日志里核对同一时刻的 IP/MAC 绑定。

    认证库和无线 syslog 是两条独立的采集链路（一个是计费/在线表，一个是 AC 推送的
    认证事件）。如果认证库里说"这个地址属于这个 MAC"，而无线日志在同一时段里
    这个 MAC 用的是**另一个地址**，说明认证表里的那条会话已经过期、地址被回收了，
    这个候选不可信。

    有线用户不会出现在无线日志里，所以"查不到"只表示无法交叉验证，不算失败。
    """
    key = re.sub(r"[^0-9a-fA-F]", "", str(mac or "")).upper()
    if len(key) != 12:
        return {"checked": False, "ip_match": None, "ap_match": None, "rows": 0}
    t = parse_ts(at)
    a, b = fmt(t - timedelta(minutes=minutes)), fmt(t + timedelta(minutes=minutes))
    rows = ch_soft(
        f"""
        SELECT toString(user_ip), argMax(nas_info, timestamp) AS nas, count() AS c
        FROM logs_db.syslog_wlan_data
        WHERE user_mac = '{key}'
          AND timestamp BETWEEN '{a}' AND '{b}'
        GROUP BY user_ip
        FORMAT TSV
        """
    )
    if not rows:
        return {"checked": False, "ip_match": None, "ap_match": None, "rows": 0}
    ips = {r[0] for r in rows}
    return {
        "checked": True,
        "ip_match": ip in ips,
        "other_ips": sorted(ips - {ip}),
        "rows": sum(int(r[2]) for r in rows if len(r) > 2),
    }


# 原始告警明细：报告里必须能追溯到"设备到底报了什么"
ALERT_FIELDS = ("时间", "源地址", "源端口", "目的地址", "目的端口",
                "协议", "攻击手法", "级别", "动作", "设备")


def raw_alerts(ip: str, t0: Any, t1: Any, role: str = "src",
               limit: int = 50, focus_port: Any = None,
               focus_time: Any = None) -> list[dict[str, Any]]:
    """取出触发这条结论的原始告警行。

    role="src"：这个地址是发起方（出向报告）；"dst"：是受害方（入向报告）。
    返回按时间倒序的明细，最多 limit 条；查询失败返回空表而不是抛错——
    缺明细只影响可读性，不能拖垮整份报告。

    focus_port / focus_time：把**触发本次报告的那条告警**钉进表里。共享出口在
    窗口内有几十万条告警，只按时间倒序取 50 条时，早上拉起报告的那条根本进不来，
    报告就变成"列了 50 条最近的告警，唯独没有它自己那条"。
    """
    try:
        safe = check_ip(ip)
    except ValueError:
        return []
    cond = f"toString(SrcIPAddr) = '{safe}'" if role == "src" else f"toString(DstIPAddr) = '{safe}'"
    a, b = fmt(parse_ts(t0)), fmt(parse_ts(t1))
    rows = ch_soft(
        f"""
        SELECT toString(timestamp), toString(SrcIPAddr), toString(SrcPort),
               toString(DstIPAddr), toString(DstPort), Protocol, AttackName,
               Severity, Action, source_ip
        FROM logs_db.huawei_ips_logs
        WHERE {cond} AND timestamp BETWEEN '{a}' AND '{b}'
        ORDER BY timestamp DESC
        LIMIT {int(limit)}
        FORMAT TSV
        """
    )
    if focus_port is not None and focus_time is not None and role == "src":
        try:
            port = int(focus_port)
            at = fmt(parse_ts(focus_time))
            pinned = ch_soft(
                f"""
                SELECT toString(timestamp), toString(SrcIPAddr), toString(SrcPort),
                       toString(DstIPAddr), toString(DstPort), Protocol, AttackName,
                       Severity, Action, source_ip
                FROM logs_db.huawei_ips_logs
                WHERE {cond} AND SrcPort = {port}
                  AND timestamp BETWEEN toDateTime('{at}') - INTERVAL 120 SECOND
                                    AND toDateTime('{at}') + INTERVAL 120 SECOND
                ORDER BY abs(dateDiff('second', timestamp, toDateTime('{at}')))
                LIMIT 3
                FORMAT TSV
                """
            )
            seen = {(r[0], r[2], r[3], r[4]) for r in pinned}
            rows = list(pinned) + [r for r in rows if (r[0], r[2], r[3], r[4]) not in seen]
        except (TypeError, ValueError):
            pass
    return [
        {
            "time": r[0], "src_ip": r[1], "src_port": r[2],
            "dst_ip": r[3], "dst_port": r[4], "protocol": r[5],
            "attack": r[6], "severity": r[7], "action": r[8],
            "device": r[9] if len(r) > 9 else "",
        }
        for r in rows if len(r) >= 9
    ]


def alert_section(md: Any, rows: list[dict[str, Any]], title: str = "原始告警明细") -> None:
    """把原始告警渲染成表。空表也要明确写出来，避免读者以为漏了。"""
    md.section(title)
    if not rows:
        md.p("- *窗口内没有查到原始告警行（可能已超出日志保留期，或查询失败）。*")
        return
    md.p(f"> 下列 {len(rows)} 条为设备**原始上报**，未做任何聚合，用于核对本报告的结论。")
    md.table(
        list(ALERT_FIELDS),
        [(r["time"], r["src_ip"], r["src_port"], r["dst_ip"], r["dst_port"],
          r["protocol"], f"`{r['attack']}`", r["severity"], r["action"], r["device"])
         for r in rows],
    )



def devices_for_ips(ips, t0, t1, username=None):
    """每个 IP 在窗口内被哪些设备用过。

    同一个账号可能同时挂着两台设备（手机 + 笔记本），它们各拿一个地址，
    表格按 IP 分行会让人误以为"一个人同时在用两个 IP"。把 MAC 摆出来
    才能看清是两台设备，而不是一个设备开了两个地址。
    **必须带 username**：同一个 CGNAT 地址在窗口内会被几十个人用，
    只按 IP 查会把别人的设备 MAC 算到这个账号头上（实测一个地址能查出 200 多个 MAC）。

    返回 {ip: [(mac, ap, start, last), ...]}。
    """
    ips = [check_ip(i) for i in (ips or []) if i]
    if not ips:
        return {}
    quoted = ",".join(sql_str(i) for i in ips)
    user_cond = f" AND username = {sql_str(username)}" if username else ""
    sql = f"""
        SELECT ipv4, mac, ap, start_time, last_time FROM host_histories
        WHERE ipv4 IN ({quoted}){user_cond}
          AND last_time BETWEEN '{fmt(parse_ts(t0))}' AND '{fmt(parse_ts(t1))}'
        ORDER BY last_time
    """
    rows = maria_soft(lambda cur: (cur.execute(sql), cur.fetchall())[1]) or []
    out = {}
    for row in rows:
        ip, mac, ap = str(row[0]), str(row[1] or ""), str(row[2] or "")
        if not mac:
            continue
        out.setdefault(ip, []).append((mac, ap, str(row[3]), str(row[4])))
    return out

class NatLogPoint(NamedTuple):
    time: str
    destination: str
    destination_port: int
    late_tolerance: int
    protocol: int | None


def nat_intervals(cgnat_ips, t0, t1, windows=None):
    """该账号在窗口内的 NAT 映射区间，按 (出口, 端口) 建索引。

    返回 {(nat_ip, nat_port): [(start, end, dest_ip, dest_port), ...]}。
    用途：判断某条告警时刻，这个端口**当时**是不是这个账号在用——
    端口号会回收，只有落在映射区间内才算数。

    同时并入 `iwan_flow`（带会话起止时间）与 `nat_logs`（覆盖 eduroam `210.45.118.x`
    与线路出口 `218.22.21.x` 等，仅记录时刻，按 ±NAT_MATCH_TOLERANCE 展开）。
    若传入 `windows=[(ip, start, end), ...]`，则每条内网地址只取属于该账号的时段。
    """
    ips = [check_ip(i) for i in (cgnat_ips or []) if i]
    if not ips:
        return {}
    t0s, t1s = fmt(parse_ts(t0)), fmt(parse_ts(t1))
    win_spans: list[tuple[str, str, str]] = []
    for item in (windows or []):
        if len(item) >= 3:
            win_spans.append((check_ip(item[0]), fmt(parse_ts(item[1])), fmt(parse_ts(item[2]))))

    def _in_own(inner_ip: str, ts_str: str) -> bool:
        if not win_spans:
            return True
        return any(wip == inner_ip and s0 <= ts_str <= s1 for wip, s0, s1 in win_spans)

    ip_list = ",".join(f"toIPv4('{i}')" for i in ips)
    rows = ch_soft(
        f"""
        SELECT toString(nat_ip), nat_port, toString(dest_ip), dest_port,
               toString(start_time), toString(end_time), toString(src_ip), protocol
        FROM logs_db.iwan_flow
        WHERE src_ip IN ({ip_list})
          AND start_time BETWEEN '{t0s}' AND '{t1s}'
        ORDER BY start_time
        LIMIT 500000
        FORMAT TSV
        """
    )
    idx: dict[tuple[str, int], list[tuple[str, str, str, int, str, int | None] | NatLogPoint]] = {}
    for r in rows:
        if len(r) < 6:
            continue
        try:
            if len(r) >= 7 and not _in_own(r[6], r[4]):
                continue
            protocol = int(r[7]) if len(r) >= 8 else None
            idx.setdefault((r[0], int(r[1])), []).append((r[4], r[5], r[2], int(r[3]), "", protocol))
        except ValueError:
            continue

    tol = int(getattr(config, "NAT_MATCH_TOLERANCE", 300))
    nat_rows = ch_soft(
        f"""
        SELECT toString(nat_address), nat_port, toString(destination_address),
               destination_port, toString(timestamp), toString(source_address), protocol_number
        FROM logs_db.nat_logs
        WHERE source_address IN ({ip_list})
          AND timestamp BETWEEN '{t0s}' AND '{t1s}'
          AND nat_address != 0 AND nat_port != 0
        ORDER BY timestamp
        LIMIT 500000
        FORMAT TSV
        """
    )
    for r in nat_rows:
        if len(r) < 6:
            continue
        try:
            if not _in_own(r[5], r[4]):
                continue
            protocol = int(r[6]) if len(r) >= 7 else None
            idx.setdefault((r[0], int(r[1])), []).append(NatLogPoint(r[4], r[2], int(r[3]), tol, protocol))
        except ValueError:
            continue
    return idx


def ip_holders(ips: list[str], t0: Any, t1: Any) -> dict[str, list[tuple[str, str, str]]]:
    """这些内网地址在窗口内分别被哪些账号占用过，返回 {ip: [(账号, 起, 止), ...]}。

    为什么认领要用它：认证会话会残留（掉线没注销），同一个内网地址可能在同一
    时刻有两个账号的会话都在。只按"本账号的会话区间"认领，就会把别人的流量
    认过来。宁可把事件留回队列重新归因，也不能认错人。
    """
    out: dict[str, list[tuple[str, str, str]]] = {}
    keep = []
    for ip in ips or []:
        try:
            keep.append(check_ip(str(ip)))
        except (ValueError, TypeError):
            continue
    if not keep:
        return out
    ip_list = ",".join(f"toIPv4('{i}')" for i in keep)
    rows = ch_soft(
        timeout=30,
        sql=f"""
        SELECT toString(user_ip), username, toString(min(timestamp)), toString(max(timestamp))
        FROM logs_db.syslog_wlan_data
        WHERE user_ip IN ({ip_list})
          AND timestamp BETWEEN '{fmt(parse_ts(t0))}' AND '{fmt(parse_ts(t1))}'
        GROUP BY user_ip, username
        FORMAT TSV
        """
    )
    for r in rows:
        if len(r) >= 4 and r[1]:
            out.setdefault(r[0], []).append((r[1], r[2], r[3]))

    ph = ",".join(["%s"] * len(keep))

    def _q(cur):
        cur.execute(
            f"""SELECT ipv4, username, start_time, last_time FROM host_histories
                WHERE ipv4 IN ({ph}) AND start_time <= %s AND last_time >= %s""",
            (*keep, fmt(parse_ts(t1)), fmt(parse_ts(t0))),
        )
        return cur.fetchall()

    for ip, who, s, e in (maria_soft(_q) or []):
        if ip and who:
            out.setdefault(str(ip), []).append((who, str(s), str(e)))
    return out


def ip_exclusive(ip: Any, t0: Any, t1: Any, account: str | None = None) -> bool | None:
    """这个公网地址在整个窗口内是不是只被一个账号占用（「固定 IP」的成立前提）。

    为什么必须有这一道：`identity_by_ip` 在某一刻「直连命中」只能说明**那一刻**
    这个地址是它自己在用。轮转地址（实测 222.195.91.152 一个多月里换过 16 个
    账号）任何时刻都能直连命中；一旦据此把认领范围放大到整个 ±6 小时窗口，
    窗口内其他人的告警会被整片并进来，报告还标着「精确（直连地址）」。

    三路数据取并集：无线 syslog、有线历史、在线映射。

    Returns:
        True   窗口内确实只有它一个账号
        False  窗口内出现过别的账号（不能按整 IP 认领）
        None   查询失败，判不了；调用方按 False 处理（fail-closed）
    """
    addr = str(ip or "").strip()
    if not addr:
        return False
    try:
        addr = check_ip(addr)
    except (ValueError, TypeError):
        return False
    t0s, t1s = fmt(parse_ts(t0)), fmt(parse_ts(t1))
    return memo(
        ("ip_excl", addr, t0s, t1s, str(account or "")),
        lambda: _ip_exclusive_uncached(addr, t0s, t1s, account),
        cache_none=False,
    )


def _ip_exclusive_uncached(addr: str, t0s: str, t1s: str, account: str | None = None) -> bool | None:

    def _wlan() -> set[str] | None:
        try:
            rows = ch(f"""
                SELECT DISTINCT username FROM logs_db.syslog_wlan_data
                WHERE user_ip = toIPv4('{addr}')
                  AND username != ''
                  AND timestamp BETWEEN '{t0s}' AND '{t1s}'
                FORMAT TSV
                """, timeout=30)
        except Exception:  # noqa: BLE001 - 查不到就是判不了，不能当成"只有一个人"
            return None
        return {r[0] for r in rows if r and r[0]}

    def _history(cur) -> set[str]:
        cur.execute(
            """SELECT DISTINCT username FROM host_histories
               WHERE ipv4 = %s AND username IS NOT NULL AND username != ''
                 AND start_time <= %s AND last_time >= %s""",
            (addr, t1s, t0s),
        )
        return {r[0] for r in cur.fetchall() if r and r[0]}

    def _online(cur) -> set[str]:
        cur.execute(
            """SELECT DISTINCT username FROM wlt_maps
               WHERE ip = %s AND username IS NOT NULL AND username != ''
                 AND start_time <= %s AND last_update >= %s""",
            (addr, t1s, t0s),
        )
        s1 = {r[0] for r in cur.fetchall() if r and r[0]}
        cur.execute(
            """SELECT DISTINCT username FROM host_statuses
               WHERE deleted_at IS NULL AND ipv4 = %s
                 AND username IS NOT NULL AND username != ''
                 AND start_time <= %s AND last_time >= %s""",
            (addr, t1s, t0s),
        )
        s2 = {r[0] for r in cur.fetchall() if r and r[0]}
        return s1 | s2

    wl = _wlan()
    hist = maria_soft(_history, default=None)
    online = maria_soft(_online, default=None)
    if wl is None or hist is None or online is None:
        return None
    owners = {str(x).strip() for x in (wl | hist | online) if str(x).strip()}
    if not owners:
        # 三路都没有会话：连"这个地址是谁的"都确认不了，不能按整 IP 认领
        return False
    if account:
        return owners == {str(account)}
    return len(owners) == 1


def live_runs(ip: Any, username: str, t0: Any, t1: Any) -> list[tuple[str, str]]:
    """这个账号在这个公网地址上**确实在用**的连续时段。

    轮转地址（一个 IP 一天换十几个账号）不能按整 IP 认领，但也不能什么都不认领：
    同账号的事件会因为没有报告覆盖而反复重新分析，形成「退回 → 认领 → 再退回」。
    这里给出的是"这个人在这个地址上的在线时段"，用它认领才是对的：
    别人的时段不在里面，自己的时段跑不掉。

    三路拼：无线 syslog（相邻记录 ≤ WIRELESS_SESSION_GAP 视为同一次在线）、
    有线历史会话（start_time~last_time）、在线映射（start_time~last_update）。
    查不到就返回空列表（调用方据此少认领，宁漏勿错）。
    """
    addr = str(ip or "").strip()
    if not addr or not username:
        return []
    try:
        addr = check_ip(addr)
    except (ValueError, TypeError):
        return []
    t0s, t1s = fmt(parse_ts(t0)), fmt(parse_ts(t1))
    err_before = len(_error_bag())
    return memo(
        ("live_runs", addr, str(username), t0s, t1s),
        lambda: _live_runs_uncached(addr, username, t0, t1, t0s, t1s),
        cache_predicate=lambda _v: len(_error_bag()) == err_before,
        copy_result=True,
    )


def _live_runs_uncached(addr: str, username: str, t0: Any, t1: Any, t0s: str, t1s: str) -> list[tuple[str, str]]:
    tol = int(config.NAT_MATCH_TOLERANCE)
    stitch = int(getattr(config, "WIRELESS_SESSION_GAP", 1500))

    def _wlan() -> list[str] | None:
        # ClickHouse 用反斜杠转义；账号名来自认证库，理论上可能有引号
        quoted = "'" + str(username).replace("\\", "\\\\").replace("'", "\\'") + "'"
        try:
            rows = ch(f"""
                SELECT toString(timestamp) FROM logs_db.syslog_wlan_data
                WHERE user_ip = toIPv4('{addr}')
                  AND username = {quoted}
                  AND timestamp BETWEEN '{t0s}' AND '{t1s}'
                ORDER BY timestamp
                FORMAT TSV
                """, timeout=30)
        except Exception:  # noqa: BLE001 - 查不到就不认领
            return None
        return [r[0] for r in rows if r and r[0]]

    def _sessions(cur) -> list[tuple[Any, Any]]:
        cur.execute(
            """SELECT start_time, last_time FROM host_histories
               WHERE ipv4 = %s AND username = %s
                 AND start_time <= %s AND last_time >= %s""",
            (addr, str(username), t1s, t0s),
        )
        return [(r[0], r[1]) for r in cur.fetchall() if r and r[0] and r[1]]

    def _online(cur) -> list[tuple[Any, Any]]:
        cur.execute(
            """SELECT start_time, last_update FROM wlt_maps
               WHERE ip = %s AND username = %s
                 AND start_time <= %s AND last_update >= %s""",
            (addr, str(username), t1s, t0s),
        )
        r1 = [(r[0], r[1]) for r in cur.fetchall() if r and r[0] and r[1]]
        cur.execute(
            """SELECT start_time, last_time FROM host_statuses
               WHERE deleted_at IS NULL AND ipv4 = %s AND username = %s
                 AND start_time <= %s AND last_time >= %s""",
            (addr, str(username), t1s, t0s),
        )
        r2 = [(r[0], r[1]) for r in cur.fetchall() if r and r[0] and r[1]]
        return r1 + r2

    stamps = _wlan()
    hist = maria_soft(_sessions, default=None)
    online = maria_soft(_online, default=None)
    spans: list[tuple[datetime, datetime]] = []
    for start, end in (hist or []) + (online or []):
        try:
            spans.append((parse_ts(start), parse_ts(end)))
        except (ValueError, TypeError):
            continue
    if stamps:
        try:
            times = sorted(parse_ts(x) for x in stamps)
        except (ValueError, TypeError):
            times = []
        run: list[Any] = []
        for ts in times:
            if run and (ts - run[-1]).total_seconds() > stitch:
                spans.append((run[0] - timedelta(seconds=tol), run[-1] + timedelta(seconds=tol)))
                run = []
            run.append(ts)
        if run:
            spans.append((run[0] - timedelta(seconds=tol), run[-1] + timedelta(seconds=tol)))
    if stamps is None and hist is None and online is None:
        return []

    lo, hi = parse_ts(t0), parse_ts(t1)
    clean = sorted((max(s, lo), min(e, hi)) for s, e in spans if e >= lo and s <= hi)
    merged: list[list[Any]] = []
    for start, end in clean:
        if merged and (start - merged[-1][1]).total_seconds() <= tol:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [(fmt(s), fmt(e)) for s, e in merged if e > s]


def claim_spans(lives: Any, exits: dict[str, set[int]],
                t0: Any, t1: Any, limit: int = 200000
                ) -> dict[tuple[str, int], list[tuple[str, str, str, int]]]:
    """取"认领核对"用的映射区间表，只取被认领事件真正用到的 (出口, 端口)。

    `lives` 是"内网地址 + 它属于这个账号的时段"的列表，形如
    `[{"ip": "100.64.1.2", "start": ..., "end": ...}, ...]`。
    必须带时段：CGNAT 内网地址会在不同用户之间回收，只按地址查，
    会把"这个地址后来归了别人"的那段流量也算成这个账号的。

    两路数据都取：
      - `iwan_flow`：带起止时间，能判断"这一刻还在用"；
      - `nat_logs`：只有时刻（eduroam / 线路出口只在这里），按点处理。

    性能：早先的实现按 (内网地址段 × 出口) 逐个查，一个账号换过 8 个地址、
    2 个出口就是 16 次查询；实测一份报告在这上面要跑 63 次、10 秒以上。
    现在按出口合并成一次查询（`(src_ip, nat_ip) IN (...)`），时间与地址的
    对应关系在内存里过滤——语义不变（仍然是"这条流的时间必须落在它那一段
    地址归属期内"），但查询次数从几十次降到个位数。
    """
    idx: dict[tuple[str, int], list[tuple]] = {}
    if not lives or not exits:
        return idx
    lo_all, hi_all = fmt(parse_ts(t0)), fmt(parse_ts(t1))

    spans: list[tuple[str, str, str]] = []   # (内网地址, 起, 止)
    for life in lives:
        try:
            ip = check_ip(str(life.get("ip") if isinstance(life, dict) else life[0]))
        except (ValueError, TypeError, KeyError, IndexError):
            continue
        if isinstance(life, dict):
            l0, l1 = life.get("start") or t0, life.get("end") or t1
        else:
            l0, l1 = (life[1] if len(life) > 1 else t0), (life[2] if len(life) > 2 else t1)
        try:
            lo, hi = fmt(parse_ts(l0)), fmt(parse_ts(l1))
        except (ValueError, TypeError):
            lo, hi = lo_all, hi_all
        lo, hi = max(lo, lo_all), min(hi, hi_all)
        if lo <= hi:
            spans.append((ip, lo, hi))
    if not spans:
        return idx

    def _within(ip: str, ts: str, field: str = "start") -> bool:
        """这条流的时刻是否落在这个地址归本账号的那一段里。"""
        for s_ip, s_lo, s_hi in spans:
            if s_ip != ip:
                continue
            # iwan_flow 用流的起始时刻判定，nat_logs 用记录时刻
            if s_lo <= ts <= s_hi:
                return True
        return False

    for exit_ip, ports in exits.items():
        keep = sorted(int(p) for p in ports if str(p).isdigit())[:5000]
        if not keep:
            continue
        try:
            safe = check_ip(exit_ip)
        except ValueError:
            continue
        plist = ",".join(str(p) for p in keep)
        ips = sorted({ip for ip, _, _ in spans})
        lo, hi = min(s[1] for s in spans), max(s[2] for s in spans)
        iplist = ",".join(f"'{ip}'" for ip in ips)

        for r in ch_soft(
            timeout=30,
            sql=f"""
            SELECT toString(src_ip), nat_port, toString(dest_ip), dest_port,
                   toString(start_time), toString(end_time)
            FROM logs_db.iwan_flow
            WHERE src_ip IN ({iplist}) AND nat_ip = toIPv4('{safe}')
              AND nat_port IN ({plist})
              AND start_time BETWEEN '{lo}' AND '{hi}'
            LIMIT {int(limit)}
            FORMAT TSV
            """
        ):
            if len(r) < 6:
                continue
            try:
                if not _within(r[0], r[4]):
                    continue
                idx.setdefault((safe, int(r[1])), []).append(
                    (r[4], r[5], r[2], int(r[3]), r[0]))
            except ValueError:
                continue

        for r in ch_soft(
            timeout=30,
            sql=f"""
            SELECT toString(source_address), nat_port, toString(destination_address),
                   destination_port, toString(timestamp)
            FROM logs_db.nat_logs
            WHERE source_address IN ({iplist}) AND nat_address = toIPv4('{safe}')
              AND nat_port IN ({plist})
              AND timestamp BETWEEN '{lo}' AND '{hi}'
            LIMIT {int(limit)}
            FORMAT TSV
            """
        ):
            if len(r) < 5:
                continue
            try:
                if not _within(r[0], r[4]):
                    continue
                idx.setdefault((safe, int(r[1])), []).append(
                    (r[4], r[4], r[2], int(r[3]), r[0]))
            except ValueError:
                continue
    return idx


def alert_in_window(ts, src_ip, src_port, dst_ip, dst_port, idx, slack=5, *, protocol=None):
    """这条告警发生的时刻，对应端口是否正在为这个账号工作。"""
    return alert_inner_ip(ts, src_ip, src_port, dst_ip, dst_port, idx, slack, protocol=protocol) is not None


@functools.lru_cache(maxsize=8192)
def _alert_nat_bounds(ts: str, slack: int):
    at = datetime.strptime(ts, TIME_FMT)
    return at - timedelta(seconds=slack), at + timedelta(seconds=slack)


@functools.lru_cache(maxsize=8192)
def _nat_log_bounds(ts: str, slack: int, late_tolerance: int):
    lo, hi = _alert_nat_bounds(ts, slack)
    # [log - 5, log + tolerance] overlaps [lo, hi] iff log is in this range.
    return fmt(lo - timedelta(seconds=late_tolerance)), fmt(hi + timedelta(seconds=5))


def alert_inner_ip(ts, src_ip, src_port, dst_ip, dst_port, idx, slack=5, *, protocol=None):
    """同 `alert_in_window`，但返回命中的内网地址（没命中返回 None）。

    认领时要用这个内网地址再查一次"这一刻它是谁的"：内网地址会在账号之间
    回收，两个账号的认证会话又可能重叠（掉线没注销），只凭地址属于本账号的
    会话列表还不够。
    """
    spans = idx.get((str(src_ip), int(src_port)))
    if not spans:
        return None
    try:
        normalized = str(ts)
        lo, hi = map(fmt, _alert_nat_bounds(normalized, slack))
        port = int(dst_port)
    except (ValueError, TypeError):
        return None
    proto = str(protocol or "").strip().upper()
    number = int(proto) if proto.isdecimal() else {"TCP": 6, "UDP": 17, "ICMP": 1, "ICMPV6": 58}.get(proto)
    if protocol is not None and number is None:
        return None
    for span in spans:
        if isinstance(span, NatLogPoint):
            if (span.destination == str(dst_ip) and span.destination_port == port
                    and (number is None or span.protocol == number)):
                point_lo, point_hi = _nat_log_bounds(normalized, slack, span.late_tolerance)
                if point_lo <= span.time <= point_hi:
                    return ""
            continue
        if number is not None and (len(span) < 6 or span[5] != number):
            continue
        start, end, d_ip, d_port = span[0], span[1], span[2], span[3]
        if start <= hi and end >= lo and str(d_ip) == str(dst_ip) and int(d_port) == port:
            return str(span[4]) if len(span) > 4 else ""
    return None

def identity_by_mac(mac: str, limit: int = 6) -> list[dict[str, Any]]:
    """按 MAC 反查曾绑定/登录过它的历史账号与台账线索（多源合并：`host_histories` + `host_statuses` + `mac_maps`）。

    注意（Fail-Closed 边界）：MAC 可能换机、借用或共用，此处结果**仅作为设备侧排查责任人的线索**，
    绝不作为告警当刻的实名归责断言（不把 `device_only` 升级为 `outbound`）。
    """
    key = re.sub(r"[^0-9a-fA-F]", "", str(mac or "")).lower()
    if len(key) != 12:
        return []
    err_before = len(_error_bag())
    return memo(
        ("id_mac", key, int(limit)),
        lambda: _identity_by_mac_uncached(key, limit),
        cache_predicate=lambda _v: len(_error_bag()) == err_before,
        copy_result=True,
    )


def _identity_by_mac_uncached(key: str, limit: int = 6) -> list[dict[str, Any]]:

    _bad_u = {"n/a", "n\\a", "none", "null", "-", "unknown"}

    def _valid_clue_user(val: Any) -> str:
        s = str(val or "").strip()
        if not s or s.lower() in _bad_u:
            return ""
        low = s.lower()
        if low.startswith("huawei-bras-") or "@nat" in low:
            return ""
        hx = re.sub(r"[^0-9a-f]", "", low)
        if len(hx) == 12 and len(re.sub(r"[:.-]", "", low)) == 12:
            return ""
        return s

    def _q(cur):
        cur.execute(
            """
            SELECT username, ipv4, start_time, last_time FROM host_histories
            WHERE mac = %s AND username IS NOT NULL AND username != ''
            ORDER BY last_time DESC LIMIT %s
            """,
            (key, int(limit)),
        )
        hh = cur.fetchall()
        cur.execute(
            """
            SELECT username, ipv4, start_time, last_time FROM host_statuses
            WHERE deleted_at IS NULL AND mac = %s AND username IS NOT NULL AND username != ''
            ORDER BY last_time DESC LIMIT %s
            """,
            (key, int(limit)),
        )
        hs = cur.fetchall()
        cur.execute(
            """
            SELECT username, multiuse, last_update FROM mac_maps
            WHERE mac = %s AND username IS NOT NULL AND username != ''
            LIMIT 3
            """,
            (key,),
        )
        mm = cur.fetchall()
        return hh, hs, mm

    hh_rows, hs_rows, mm_rows = maria_soft(_q) or ([], [], [])
    out: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str]] = set()

    for r in list(hs_rows or []) + list(hh_rows or []):
        u = _valid_clue_user(r[0])
        if not u:
            continue
        ip_v = str(r[1] or "")
        st_v = str(r[2] or "")[:19]
        la_v = str(r[3] or "")[:19]
        dk = (u, ip_v, la_v[:10])
        if dk in seen_keys:
            continue
        seen_keys.add(dk)
        out.append({
            "username": u,
            "ip": ip_v,
            "start": st_v,
            "last": la_v,
            "source": "认证会话历史",
        })
        if len(out) >= limit:
            return out

    for r in mm_rows or []:
        u = _valid_clue_user(r[0])
        if not u or any(x["username"] == u for x in out):
            continue
        multi = int(r[1] or 0)
        la_v = str(r[2] or "")[:19]
        tag = f"MAC台账(共用×{multi})" if multi > 1 else "MAC台账绑定"
        out.append({
            "username": u,
            "ip": f"[{tag}]",
            "start": "—",
            "last": la_v,
            "source": "mac_maps",
        })
        if len(out) >= limit:
            break

    return out

def nat_layers(ip: str) -> int:
    """这个地址处在 NAT 链的第几层：0=不是出口，1=单层出口，2=中间层（还要再转一次）。

    实测拓扑（2026-11-05 全天 nat_logs + iwan_flow 交叉验证）：

        100.64.x  --iwan-->  222.195.81.x / 211.86.159.x  --边界-->  202.141.176.10
                                                                    218.104.71.166
                                                                    218.22.21.x（9 个）
        100.64.x  --iwan-->  210.45.118.x  --直接出网，不再转换-->

    所以 222.195.81.x 上看到的告警不能直接拿去查认证库——那是中间层，
    后面还挂着 100.64.x 的用户。少走一跳就会停在"查无此人"。

    访客池（202.141.180-191）返回 0：它是"落地"的共用地址，不在出向链上。
    这类告警不需要再往下钻，而是直接判定"只能给 MAC"。
    """
    # 清单判成单台主机的地址不加层：222.195.81.0/24 常量把整段当中间层，
    # 但 .220 以后是真实有线设备，给它们算 2 层会让溯源多跳一次。
    if single_host_class(ip) in (1, 2, 3):
        return 0
    if not is_nat_egress(ip):
        return 0
    return 2 if is_nat_middle(ip) else 1


def is_nat_middle(ip: str) -> bool:
    """NAT 中间层：本身是公网地址，但还会被边界设备再转一次。"""
    return _in_nets(parse_addr(ip), _NAT_MIDDLE_NETS)


def is_nat_border(ip: str) -> bool:
    """最外层出口：全网流量最终只从这几个地址出去。"""
    addr = parse_addr(ip)
    return isinstance(addr, ipaddress.IPv4Address) and str(addr) in config.NAT_BORDER_HOSTS


def descend_nat(
    addr: str, port: Any, at: Any, dest_ip: str | None = None,
    window_sec: int | None = None, max_hops: int = 2,
) -> list[str]:
    """沿 NAT 链往下走，返回 [起点, 第一跳, 第二跳…]。

    只在起点是出口时才往下钻，普通地址原样返回 [addr]。
    每一跳都用同一个端口反查——实测两层 NAT 都保留源端口
    （100.64.179.103:54160 → 222.195.81.103:54160 → 218.104.71.166:54160），
    所以端口是可以一路带下去的。
    """
    hops = [addr]
    cur = addr
    for _ in range(max_hops):
        if not is_nat_egress(cur) or single_host_class(cur) in (1, 2, 3):
            break
        atoms = nat_atoms(cur, port, at, dest_ip=dest_ip, window_sec=window_sec)
        if not atoms and dest_ip:
            atoms = nat_atoms(cur, port, at, window_sec=window_sec)
        if not atoms:
            break
        cur = atoms[0]["cgnat_ip"]
        if cur in hops:          # 自环，别无限往下走
            break
        hops.append(cur)
        if not is_nat_middle(cur):
            break
    return hops


def auth_coverage(ip: str, t0: Any, t1: Any) -> bool | None:
    """这个内网地址在窗口内**曾经**出现在认证库里吗（不限具体时刻）。

    返回三种值，调用方必须区分，不能把"查失败"当成"查不到"：

      True  —— 有过记录，只是没覆盖告警那一刻（地址可能被回收换了人）；
      False —— 确实一条都没有，这个网段没纳入认证采集；
      None  —— 查询本身失败，什么都不能断言。

    为什么要分：10.10.0~10.10.20 这一段实测就是"流量一亿条、认证库全天零
    记录、交换机 ARP 也没有"。前半句和后半句必须分开说：零记录是真的，
    但那不等于"没人"——这段是 iWAN 门户用户，账号在网关流记录的 account
    列里（见 nat_atoms / resolve_identity），补采集反而解决不了问题。
    而查询失败时如果也写成"该网段未纳管"，那就是拿故障当结论。
    """
    def _ask() -> bool | None:
        def run(cur):
            cur.execute(
                """SELECT COUNT(*) FROM host_histories
                   WHERE ipv4 = %s AND last_time >= %s AND start_time <= %s""",
                (ip, fmt(parse_ts(t0)), fmt(parse_ts(t1))),
            )
            row = cur.fetchone()
            return bool(row and row[0])

        # default=None：失败时返回 None，而不是 False
        return maria_soft(run, default=None)

    return memo(("coverage", ip, _ts_bucket(t0, 1800), _ts_bucket(t1, 1800)), _ask, cache_none=False)


def resolve_identity(
    ip: str, port: Any = None, t0: Any = None, t1: Any = None, at: Any = None,
    dest_ip: str | None = None, force_nat: bool = False, *, direct_only: bool = False,
) -> dict[str, Any]:
    """完整身份定位（带批内精确记忆化缓存：同批次跑完后的 claim_audit 时刻级复核可直接复用回执，若有底层查询错误则拒绝缓存）。"""
    if t0 is None or t1 is None:
        raise ValueError("resolve_identity 需要时间窗")
    t0s, t1s = fmt(parse_ts(t0)), fmt(parse_ts(t1))
    ats = fmt(parse_ts(at)) if at is not None else ""
    norm_port = str(port if port not in (None, "", 0, "0") else "")
    norm_dest = str(dest_ip or "").strip()
    # 若查询针对近 15 分钟内的实时告警，TTL 收紧到 300s；历史跑批窗口使用 BATCH_MEMO_TTL (默认 1 小时)
    is_recent = False
    with contextlib.suppress(Exception):
        ref_chk = parse_ts(ats or t1s)
        is_recent = (datetime.now() - ref_chk).total_seconds() < 900
    eff_ttl = 300.0 if is_recent else float(getattr(config, "BATCH_MEMO_TTL", 3600.0))
    err_before = len(_error_bag())
    return memo(
        ("resolve_id", str(ip).strip(), norm_port, t0s, t1s, ats, norm_dest, bool(force_nat), bool(direct_only)),
        lambda: _resolve_identity_uncached(ip, port, t0, t1, at, dest_ip, force_nat, direct_only=direct_only),
        ttl=eff_ttl,
        cache_predicate=lambda _v: len(_error_bag()) == err_before,
        copy_result=True,
    )


def _resolve_identity_uncached(
    ip: str, port: Any = None, t0: Any = None, t1: Any = None, at: Any = None,
    dest_ip: str | None = None, force_nat: bool = False, *, direct_only: bool = False,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "target_ip": ip,
        "chain": [],
        "cgnat_ip": None,
        "identity": None,
        "confidence": "none",
        "candidates": [],
        "direct": False,
        "nat_offset_sec": None,
        "time_uncertain": False,
        "nearest": [],
        "ambiguous_candidates": [],
        "dest_narrowed": False,
        # 机器可读的结论：attributed / ambiguous / no_session / no_record
        "outcome": "",
        "dest_unique": "",
    }
    if t0 is None or t1 is None:
        raise ValueError("resolve_identity 需要时间窗")

    if not force_nat and at is not None:
        from alert_aggregation import load_roles, observed_role
        force_nat = observed_role(load_roles(config.BASE_DIR), ip, at)[0] == "shared"
    direct = None if force_nat else identity_by_ip(ip, t0, t1, at=at)
    # 固定 IP 上多人同时在线：认证库能查到人，但查到的不是「一个」人。
    # 这时挑谁都是猜，宁可判成账号不唯一，交给人去核。
    if direct and direct.get("ambiguous_accounts"):
        who = "、".join(direct["ambiguous_accounts"][:6])
        result["chain"].append(
            f"认证库命中但账号不唯一：{ip} 在告警时刻有 "
            f"{len(direct['ambiguous_accounts'])} 个账号同时在线（{who}），不猜")
        result["identity"] = direct
        result["outcome"] = "multi_account"
        result["ambiguous_candidates"] = list(direct["ambiguous_accounts"])
        return result
    if direct and direct.get("username"):
        result["identity"] = direct
        result["chain"].append(f"直连命中认证库：{ip} → {direct['username']}")
        result["confidence"] = "exact" if direct.get("direct") else "account_only"
        # 直连命中意味着这个公网地址就是该账号自己在用，没有经过 NAT。
        # 调用方靠这个标记把"整个 IP"当成认领范围，否则报告会没有覆盖范围。
        result["direct"] = True
        result["outcome"] = "attributed"
        return result

    if direct:
        result["chain"].append(f"认证库部分命中：{ip} 仅查到 MAC/端口，账号缺失")
        result["identity"] = direct
        # 「这一刻没有账号」和「这个地址没有账号」是两件事。自动分配的固定地址
        # 会在用户之间回收，换人之间常有几十分钟空档；报告只说前者，读者才不会
        # 以为这份数据缺了。顺带把窗口内的主人记下来，供报告说明"断档"。
        near = identity_by_ip(ip, t0, t1) or {}
        if near.get("username"):
            result["owner_in_window"] = near["username"]
            result["chain"].append(
                f"同窗口内这个地址属于 {near['username']}，但告警时刻不在其绑定区间内"
                f"（换人/掉线之间的空档，不能顺手算到他头上）"
            )

    # 访客池不是出口，没有"端口→人"这回事：固定公网 IP 后面是几十台不认证设备。
    # 硬走 NAT 反查只会得到"没有 CGNAT 映射"，把"只能给 MAC"误写成"查无此人"。
    if not force_nat and is_guest_nat(ip):
        result["chain"].append(
            f"{ip} 是访客无线共用地址（第 7 类）：固定公网 IP，背后几十台设备均不认证，"
            f"认证库没有账号；只能按 MAC 定位，按 IP 无法指人"
        )
        result["outcome"] = "guest_pool"
        return result

    if direct_only and not force_nat:
        result["chain"].append(f"归属证据支持 {ip} 在告警时段固定使用，转入设备侧取证。")
        result["outcome"] = "fixed_public"
        return result

    # ---- NAT 还原：两条证据必须同时成立 ----
    #   证据一  流表里有一条离告警很近的记录（行级，不聚合。聚合出来的"映射区间"
    #           会被同一个端口上的其他人共用，ZeroTier 9993 上 4 个人能同时"覆盖"
    #           告警时刻，用它判定必然出错）
    #   证据二  该内网地址在**告警那一刻**有认证会话（窄窗口，不能用 ±6 小时；
    #           用 6 小时等于"他当天来过就算他"，这正是之前指错人的根源）
    # 两条都满足的地址恰好一个才归因。不唯一 → 不归因；一条都没有 → 不归因。
    # 宁可出「未归属」，也绝不指到别人头上。
    if at is None:
        # 没有告警时刻就做不了时间收敛，只能退回"窗口内最活跃"的映射，并标注存疑。
        candidates = reverse_nat(ip, port, t0, t1) or reverse_nat(ip, None, t0, t1)
        if not candidates:
            result["chain"].append(f"反向 NAT 未命中：{ip} 在窗口内没有 CGNAT 映射记录")
            return result
        result["candidates"] = candidates[:10]
        for cand in candidates:
            inner = identity_by_ip(cand["cgnat_ip"], t0, t1)
            if inner and inner.get("username"):
                result["identity"] = inner
                result["cgnat_ip"] = cand["cgnat_ip"]
                result["time_uncertain"] = True
                result["chain"].append(
                    f"NAT 穿透（未提供告警时刻，按窗口内最活跃映射，归属存疑）："
                    f"{ip} → {cand['cgnat_ip']} → {inner['username']}"
                )
                result["confidence"] = "account_only"
                return result
        result["chain"].append("NAT 已还原到 CGNAT 层，但认证库未查到账号")
        return result

    moment = parse_ts(at)
    tol = config.NAT_MATCH_TOLERANCE

    # 先确认这个地址到底是不是 NAT 出口。不是的话就没有"端口→人"这回事，
    # 硬去查只会得到一堆误导性的"查不到"，正确结论是"直连地址，认证库里没有这个人"。
    carrier = appears_as_nat_carrier(
        ip, moment - timedelta(hours=24), moment + timedelta(hours=24)
    )
    # 静态出口段优先于动态查询结果：窗口内没有流记录只说明这期间没人上网，
    # 不等于它不是出口。只有"动态查不到 + 静态也不在出口段"才能断言是直连地址。
    # 例外：八类清单把它判成单台主机（第 1/2/3 类）。常量按整段划，
    # 222.195.81.0/24 的 .225–.243 就是被这样误划进出口段的真实设备。
    if carrier is False and (not is_nat_egress(ip) or single_host_class(ip) in (1, 2, 3)):
        if single_host_class(ip) in (1, 2, 3):
            why = "八类清单把它判成单台主机（有 MAC/账号级证据），不是 NAT 出口池"
        else:
            why = "±24 小时内没有任何 iwan_flow 映射，且不在配置的出口段内"
        result["chain"].append(f"{ip} 不是 NAT 出口（{why}），按直连地址查认证库未命中账号")
        result["outcome"] = "not_nat"
        return result

    # 窗口从窄到宽逐级放宽：真凶的流记录通常就在告警前后几秒，
    # 5 秒内唯一 = 基本可定；不唯一就说明这条端口那一刻确实被多人共用，不能猜。
    # 只有"窄窗口里一条都没有"才值得放宽（可能是漏记了一个包），
    # 因为放宽只会让候选变多，不会变少。
    def _match(
        dest: str | None,
        windows: tuple[int, ...] = (5, 15, 60, config.NAT_MATCH_MAX_GAP),
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int, list[dict[str, Any]]]:
        """在逐级放宽的窗口上匹配 NAT 候选。

        `dest` 给定时只认「这个端口 + 这个目的地址」的使用者——端口被回收给别人时
        不会误认；未给定或未命中目的地址而退回纯端口匹配时，调用方收紧最大窗口至 60s，
        拒绝跨分钟级端口复用的不可靠归因。
        """
        verified_ok: list[dict[str, Any]] = []
        no_session: list[dict[str, Any]] = []
        used = 0
        near: list[dict[str, Any]] = []
        for window in windows:
            atoms = nat_atoms(ip, port, at, dest_ip=dest, window_sec=window)
            # 注意：这里不能在"目的地址查不到"时退回端口匹配。
            # 那等于在窄窗口上先拿端口凑出一个候选（可能是另一个目的的人），
            # 一旦它通过验证就 break 了，真正对得上目的的那个人再也没机会出现。
            # 目的收敛失败要整轮退回去做，由调用方决定（见 _match(None)）。
            if not atoms:
                continue
            # 同一个内网地址可能有多条流记录，按地址去重只留最近的那条
            dedup: dict[str, dict[str, Any]] = {}
            for atom in atoms:
                prev = dedup.get(atom["cgnat_ip"])
                if prev is None or atom["gap_sec"] < prev["gap_sec"]:
                    dedup[atom["cgnat_ip"]] = atom
            atoms = sorted(dedup.values(), key=lambda x: x["gap_sec"])
            if not near:
                near = atoms[:5]
            used = window
            pending = [a for a in atoms
                       if not any(v["cgnat_ip"] == a["cgnat_ip"] for v in verified_ok)]

            # 一个候选要串三跳：中间层再解码 → 认证库 → 无线/有线正向核对，
            # 每跳都是一次数据库往返（合计约 0.7 秒）。候选之间彼此独立，
            # 8 个候选串着跑就是 6 秒，并发跑只花最慢那个的时间。
            def _verify(atom: dict[str, Any]):
                inner_ip = atom["cgnat_ip"]
                via = None
                # 中间层地址（222.195.81.x / 211.86.159.x）后面还挂着 CGNAT 用户，
                # 必须再走一跳。否则拿中间池地址去认证库查，只会得到"查无此人"，
                # 而报告会写成"该 NAT 出口没有账号"，把真相藏起来。
                if is_nat_middle(inner_ip):
                    hop = descend_nat(
                        inner_ip, port, at, dest_ip=dest, window_sec=window, max_hops=1
                    )
                    if len(hop) > 1:
                        via, inner_ip = inner_ip, hop[1]
                # 要求这个内网地址的会话区间把告警时刻包在里面（不是"窗口内有交集"）
                inner = identity_by_ip(inner_ip, t0, t1, at=at)
                if not (inner and inner.get("username")):
                    # 认证库查不到不代表没人：iWAN 门户的用户（10.10.x 地址池）不在
                    # host_histories 里，但网关流记录自带 account。收下这条线索，
                    # 用不用由下面统一判——必须「窗口内只有一个账号」且「流区间盖住
                    # 告警时刻」，否则只能算线索，不能算证据。
                    acct = (atom.get("account") or "").strip()
                    if acct:
                        atom["iwan_account"] = acct
                        atom["iwan_unique"] = int(atom.get("account_count") or 0) == 1
                        atom["iwan_covers"] = int(atom.get("covers") or 0) > 0
                    return atom, inner_ip, via, inner, None, None
                # 正向验证：拿内网地址 + MAC 去无线日志里核对同一时段的 IP/MAC 绑定。
                # 认证库若已过期（地址被回收给别人），这里会显示这个 MAC 当时在用另一个地址。
                mac = inner.get("mac")
                wlan = wlan_crosscheck(inner_ip, mac, at)
                if wlan.get("checked") and not wlan.get("ip_match"):
                    return atom, inner_ip, via, inner, wlan, None
                # 有线侧：交换机自己的 IP/MAC 绑定快照（独立于认证库）
                wired = wired_crosscheck(inner_ip, mac, at)
                return atom, inner_ip, via, inner, wlan, wired

            checked = pmap([lambda a=a: _verify(a) for a in pending])

            for res in checked:
                if res is None:
                    # 这一路查询本身挂了（不是"查无此人"）：不猜，跳过该候选。
                    continue
                atom, inner_ip, via, inner, wlan, wired = res
                if via:
                    atom["via_middle"] = via
                    atom["cgnat_ip"] = inner_ip
                if not (inner and inner.get("username")):
                    if atom.get("iwan_account") and atom.get("iwan_unique") and atom.get("iwan_covers"):
                        acct = atom["iwan_account"]
                        who = _empty_identity(atom["cgnat_ip"])
                        who.update(username=acct, source="iwan_flow")
                        verified_ok.append({**atom, "identity": who, "username": acct})
                        continue
                    if not any(a["cgnat_ip"] == atom["cgnat_ip"] for a in no_session):
                        no_session.append(atom)
                    continue
                if wlan is not None and wlan.get("checked") and not wlan.get("ip_match"):
                    atom["rejected_by"] = (
                        f"无线日志显示该 MAC 当时在用 {', '.join(wlan.get('other_ips') or []) or '别的地址'}"
                    )
                    if not any(a["cgnat_ip"] == atom["cgnat_ip"] for a in no_session):
                        no_session.append(atom)
                    continue
                atom["crosscheck"] = {"wlan": wlan or {}, "wired": wired or {}}
                verified_ok.append({**atom, "identity": inner, "username": inner["username"]})
            if verified_ok:
                break
        return verified_ok, no_session, used, near

    # 目的地址才是真正的 NAT 五元组：端口会被回收给别人，目的不会跟着错。
    # 所以**只要给了目的地址就先按它收敛**，不再要求"端口上已经有两个确认候选"。
    # 以前那条条件恰恰漏掉了最危险的情形——端口上只剩一个候选（真正对得上目的的
    # 那个人因为"没会话"被踢出了 verified，而它去的是另一个目的地），于是这个
    # 唯一候选被当成结论，把别人认成了账号。宁可未归属，也不能这样认。
    verified: list[dict[str, Any]] | None = None
    without_session: list[dict[str, Any]] = []
    used_window = 0
    nearest: list[dict[str, Any]] = []
    dest_narrowed = False
    dest_unique: dict[str, Any] | None = None
    narrowed_dest = None
    if dest_ip:
        try:
            narrowed_dest = check_ip(dest_ip)
        except (ValueError, TypeError):
            narrowed_dest = None
    if narrowed_dest:
        v2, w2, used2, near2 = _match(narrowed_dest)
        if v2 or w2:
            # 目的地址给出了一组明确的候选：以它为准，端口级结果作废
            verified, without_session, used_window, nearest = v2, w2, used2, near2
            # 只有"目的地址把它收敛到唯一一个"才算采信了目的收敛；
            # 收敛完还是多个说明目的地址没能区分，结论仍然是存疑。
            if len(v2) == 1:
                dest_narrowed = True
                result["dest_narrowed"] = True
            elif not v2 and len(w2) == 1:
                # 目的地址把范围收敛到唯一一个人，但他当时没有认证会话。
                # 这比"N 个候选"有用得多：它直接指向"去查这个人的上下线记录"。
                # 仍然不归因——没有会话就不是证据。
                dest_unique = w2[0]
    if verified is None:
        # 没给目的地址，或目的地址在流表里一次都没出现过（如单向/短包漏采）：
        # 退回端口级匹配时严格限制在 <=60 秒窄窗口内，绝不放宽到 1800 秒去硬凑不可靠归属！
        verified, without_session, used_window, nearest = _match(None, windows=(5, 15, 60))
        if verified and len(verified) == 1 and int(verified[0].get("gap_sec") or 0) > 60:
            without_session = list(without_session) + verified
            verified = []
    result["nearest"] = nearest

    # 端口上有多个候选，但目的地址把它们收敛到唯一一个人——可惜这个人当时
    # 没有认证会话。不归因（没会话就不是证据），但这条线索比"N 个候选"有用：
    # 它直接指向"去查这个地址的上下线记录"。
    if dest_unique:
        result["outcome"] = "dest_unique"
        result["dest_unique"] = dest_unique["cgnat_ip"]
        tail = "这个地址当时没有认证会话，仍然不能认定"
        if dest_unique.get("iwan_account") and not dest_unique.get("iwan_covers"):
            tail = (f"iWAN 流记录里这个地址是 {dest_unique['iwan_account']}，"
                    f"但那条流的起止时间没盖住告警时刻，仍然不能认定")
        elif dest_unique.get("iwan_account"):
            tail = f"这个地址在 iWAN 流里是 {dest_unique['iwan_account']}，仍然不能认定"
        result["chain"].append(
            f"该端口此刻有 {len(verified) + len(without_session)} 个候选都能对上告警时刻，"
            f"但按目的地址 {check_ip(dest_ip)} 收敛后只有 {dest_unique['cgnat_ip']} 用过它"
            f"（差 {dest_unique['gap_sec']} 秒）；{tail}"
        )
        return result

    if not verified:
        # outcome 是给下游分流用的机器可读结论，别让调用方去正则匹配中文句子：
        #   no_session = 已还原到具体内网地址，但那个地址当时没有登录记录
        #   no_record  = 连 NAT 流记录都没有（端口在窗口内一次都没出现）
        result["outcome"] = "no_session" if without_session else "no_record"
        if without_session:
            detail = "、".join(f"{a['cgnat_ip']}(差 {a['gap_sec']} 秒)" for a in without_session[:4])
            rejected = [a for a in without_session if a.get("rejected_by")]
            no_sess = [a for a in without_session if not a.get("rejected_by")]
            if no_sess and rejected:
                head = "候选中没有通过校验的"
            elif rejected:
                head = "候选被正向验证排除"
            else:
                head = "候选在告警时刻没有认证会话"
            result["chain"].append(
                f"NAT 已还原到 CGNAT 层，但{head}"
                f"（{len(without_session)} 个候选：{detail}）"
            )
            for a in rejected[:3]:
                result["chain"].append(f"  候选 {a['cgnat_ip']} 被排除：{a['rejected_by']}")
            if rejected:
                result["ambiguous_candidates"] = rejected[:5]

            # 再分一层：是"这个网段压根没纳管"，还是"纳管了但他当时不在线"。
            # 前者是数据源缺失，报告里必须说清楚，否则读者会以为放宽窗口就能查到。
            # 注意：只有每个候选都**确实查到 0 条**才敢下这个结论；只要有一个候选
            # 查询失败（None），就什么都不说，退回原始的"没有会话"。
            probes = without_session[:6]
            covered = pmap([lambda a=a: auth_coverage(a["cgnat_ip"], t0, t1) for a in probes],
                           workers=len(probes) or 1)
            if probes and all(c is False for c in covered) and not any(
                    a.get("iwan_account") for a in probes):
                result["outcome"] = "no_coverage"
                result["no_coverage"] = True
                result["chain"].append(
                    "这些内网地址在认证库里**整个窗口内一条记录都没有**——该网段未纳入认证采集"
                    "（交换机 ARP 里也没有），不是「时刻没对上」。补不到这一段的认证/ARP 数据，"
                    "重跑多少次结论都一样"
                )
            elif probes and any(a.get("iwan_account") for a in probes):
                # 有账号但不能用：必须说清是哪一条不成立，否则读的人会以为没数据。
                why = []
                for a in probes:
                    if not a.get("iwan_account"):
                        continue
                    if not a.get("iwan_unique"):
                        why.append(f"{a['cgnat_ip']} 的账号在窗口内不止一个（{a['iwan_account']} 等）")
                    elif not a.get("iwan_covers"):
                        why.append(f"{a['cgnat_ip']} 在 iWAN 流里是 {a['iwan_account']}，"
                                   f"但那条流的起止时间没盖住告警时刻")
                if why:
                    result["chain"].append(
                        "iWAN 流记录里能查到账号，但不足以认定：" + "；".join(why[:3])
                    )
        else:
            result["chain"].append(
                f"时间定位失败：{ip}:{port if port else '*'} 在告警时刻前后 "
                f"{config.NAT_MATCH_MAX_GAP} 秒内没有任何流记录，无法确定是谁"
            )
        return result

    if len(verified) == 1:
        pick = verified[0]
        result["identity"] = pick["identity"]
        result["cgnat_ip"] = pick["cgnat_ip"]
        result["nat_offset_sec"] = pick["gap_sec"]
        # 超过 5 秒就属于"放宽窗口后才唯一"，不是贴身命中，必须标注
        result["time_uncertain"] = pick["gap_sec"] > 5
        result["match_window_sec"] = used_window
        extra = ""
        if pick["gap_sec"] > 5:
            if dest_narrowed:
                extra += f"，按目的地址收敛后 ±{used_window} 秒内仅此一个使用者"
            else:
                extra += f"，该端口在 ±{used_window} 秒内仅此一个使用者"
        cc = pick.get("crosscheck") or {}
        wlan_ok = bool((cc.get("wlan") or {}).get("checked") and (cc.get("wlan") or {}).get("ip_match"))
        wired_ok = bool((cc.get("wired") or {}).get("checked") and (cc.get("wired") or {}).get("mac_match"))
        if wlan_ok and wired_ok:
            extra += "，无线日志与交换机侧双向一致"
        elif wlan_ok:
            extra += "，且无线日志在同时段的 MAC/IP 绑定一致"
        elif wired_ok:
            extra += "，且交换机侧同时段记录到同一个 MAC"
        result["switch"] = (cc.get("wired") or {}).get("switch") or ""
        result["switch_port"] = (cc.get("wired") or {}).get("port") or ""
        result["vlan"] = (cc.get("wired") or {}).get("vlan") or ""
        if dest_narrowed:
            result["chain"].append(
                f"该端口此刻有多个使用者，按目的地址 {check_ip(dest_ip)} 收敛后只剩 "
                f"{pick['cgnat_ip']} 一个"
            )
        if pick.get("iwan_account"):
            result["iwan_account"] = pick["username"]
            result["chain"].append(
                f"NAT 穿透成功：{ip}:{port} → {pick['cgnat_ip']} → {pick['username']}"
                f"（账号取自 iWAN 网关的流记录 `account` 字段：该出口端口这一刻只有这一个账号，"
                f"且这条流的起止时间盖住了告警时刻；该地址不在认证库 host_histories 里，"
                f"没有 MAC/物理位置可交叉验证）"
            )
        else:
            result["chain"].append(
                f"NAT 穿透成功：{ip}:{port} → {pick['cgnat_ip']} → {pick['username']}"
                f"（流记录距告警 {pick['gap_sec']} 秒，该地址在告警时刻有认证会话{extra}）"
            )
        result["confidence"] = "exact" if pick["identity"].get("direct") else "account_only"
        result["outcome"] = "attributed"
        return result

    if len(verified) > 1:
        result["outcome"] = "ambiguous"
        result["ambiguous_candidates"] = verified[:5]
        names = "、".join(
            f"{v['cgnat_ip']}（{v['username']}，差 {v['gap_sec']} 秒）" for v in verified[:3]
        )
        result["chain"].append(
            f"归因存疑，不作判定：{len(verified)} 个地址同时满足「流记录贴近告警」"
            f"和「告警时刻有认证会话」——{names}"
        )
        return result



# --------------------------------------------------------------------------
# SQL 字面量与入参校验
# --------------------------------------------------------------------------
_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def check_ip(ip: Any) -> str:
    """校验并规范化 IPv4 字面量，防止把告警字段直接拼进 SQL。"""
    text = str(ip).strip()
    if not _IPV4.match(text):
        raise ValueError(f"非法 IPv4 字面量: {ip!r}")
    parts = [int(p) for p in text.split(".")]
    if any(p > 255 for p in parts):
        raise ValueError(f"非法 IPv4 字面量: {ip!r}")
    return ".".join(str(p) for p in parts)


def sql_str(text: Any) -> str:
    """转义为 ClickHouse 单引号字符串字面量（含引号）。"""
    return "'" + str(text).replace("\\", "\\\\").replace("'", "\\'") + "'"


# --------------------------------------------------------------------------
# 用户 IP 生命周期
# --------------------------------------------------------------------------
def user_ip_lifecycles(username: str, t0: Any, t1: Any) -> list[dict[str, Any]]:
    """查询某个账号在窗口内用过的全部 IP 及其活跃区间（无线 + 有线）。

    返回的 IP 可能是 CGNAT（100.64.x）也可能是直连公网地址，
    下游据此决定是否需要走 NAT 补链。
    """
    t0d, t1d = parse_ts(t0), parse_ts(t1)
    t0s, t1s = fmt(t0d), fmt(t1d)
    lives: dict[str, dict[str, Any]] = {}

    def _add(ip, start, end, kind):
        ip = str(ip or "").strip()
        if not ip or ip in ("0.0.0.0", "::", "::1"):
            return
        try:
            check_ip(ip)
        except ValueError:
            return
        start = max(parse_ts(start), t0d)
        end = min(parse_ts(end), t1d)
        if end < start:
            return
        item = lives.get(ip)
        if item:
            item["start"] = min(item["start"], fmt(start))
            item["end"] = max(item["end"], fmt(end))
            if kind not in item["kinds"]:
                item["kinds"].append(kind)
        else:
            lives[ip] = {
                "ip": ip,
                "start": fmt(start),
                "end": fmt(end),
                "kinds": [kind],
                "cgnat": is_cgnat(ip),
            }

    rows = ch_soft(
        f"""
        SELECT toString(user_ip) AS ip, min(timestamp) AS s, max(timestamp) AS e
        FROM logs_db.syslog_wlan_data
        WHERE username = {sql_str(username)}
          AND timestamp BETWEEN '{t0s}' AND '{t1s}'
        GROUP BY ip
        FORMAT TSV
        """
    )
    for r in rows:
        if len(r) >= 3:
            _add(r[0], r[1], r[2], "无线")

    def _wired(cur):
        cur.execute(
            """
            SELECT ipv4, start_time, last_time FROM host_histories
            WHERE username = %s AND start_time <= %s AND last_time >= %s
            """,
            (username, t1s, t0s),
        )
        wired = cur.fetchall()
        cur.execute(
            """
            SELECT ip, start_time, last_update FROM wlt_maps
            WHERE username = %s AND start_time <= %s AND last_update >= %s
            """,
            (username, t1s, t0s),
        )
        return wired, cur.fetchall()

    got = maria_soft(_wired)
    if got:
        for ip, start, end in got[0]:
            if ip:
                _add(ip, start, end, "有线")
        for ip, start, end in got[1]:
            if ip:
                _add(ip, start, end, "在线")

    return sorted(lives.values(), key=lambda x: x["start"])


# --------------------------------------------------------------------------
# Markdown 拼装
# --------------------------------------------------------------------------
def md_escape(text: Any) -> str:
    return str(text if text is not None else "").replace("|", "\\|").replace("\n", " ")


CN_NUMS = "一二三四五六七八九十"


class Md:
    """极简 Markdown 构造器，避免各脚本各拼一套。"""

    def __init__(self, title: str):
        self.lines: list[str] = [f"# {title}", ""]
        self._sec = 0

    def section(self, title: str) -> "Md":
        """自动编号的二级标题（一、二、三…），避免可选章节导致编号跳号。"""
        self._sec += 1
        idx = self._sec - 1
        num = CN_NUMS[idx] if idx < len(CN_NUMS) else str(self._sec)
        self.lines += [f"## {num}、{title}", ""]
        return self

    def h2(self, text: str) -> "Md":
        self.lines += [f"## {text}", ""]
        return self

    def h3(self, text: str) -> "Md":
        self.lines += [f"### {text}", ""]
        return self

    def p(self, text: str = "") -> "Md":
        self.lines += [text, ""]
        return self

    def bullets(self, items: Iterable[str]) -> "Md":
        for item in items:
            self.lines.append(f"- {item}")
        self.lines.append("")
        return self

    def table(self, headers: Sequence[str], rows: Iterable[Sequence[Any]]) -> "Md":
        self.lines.append("| " + " | ".join(headers) + " |")
        self.lines.append("| " + " | ".join([":---"] * len(headers)) + " |")
        for row in rows:
            self.lines.append("| " + " | ".join(md_escape(c) for c in row) + " |")
        self.lines.append("")
        return self

    def code(self, text: str) -> "Md":
        self.lines += ["```text", text.rstrip(), "```", ""]
        return self

    def note(self, kind: str, text: str) -> "Md":
        self.lines += [f"> [!{kind}]", f"> {text}", ""]
        return self

    def raw(self, text: str) -> "Md":
        self.lines.append(text)
        return self

    def image(self, path: str | os.PathLike, alt: str = "") -> "Md":
        """插入同级图片。用文件名而不是绝对路径，报告整包移走也不会断链。"""
        self.lines += [f"![{alt or Path(path).stem}]({Path(path).name})", ""]
        return self

    def text(self) -> str:
        return "\n".join(self.lines).rstrip() + "\n"


# --------------------------------------------------------------------------
# 报告落盘
# --------------------------------------------------------------------------
def ensure_dir(path: str | os.PathLike) -> Path:
    target = Path(path)
    target.mkdir(parents=True, exist_ok=True)
    return target


def save_report(path: str | os.PathLike, content: str) -> Path:
    target = Path(path)
    ensure_dir(target.parent)
    target.write_text(content, encoding="utf-8")
    return target


def save_evidence(report_path: str | os.PathLike, evidence: dict[str, Any]) -> Path:
    """在报告旁边落一份结构化证据，供 LLM 预审与状态库使用。"""
    target = Path(str(report_path) + ".json")
    target.write_text(json.dumps(evidence, ensure_ascii=False, indent=2), encoding="utf-8")
    return target
