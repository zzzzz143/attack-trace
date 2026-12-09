"""Read-only inventory and tunnel audit results for the Flask dashboard."""

from __future__ import annotations

import csv
import hashlib
import ipaddress
import io
import json
from collections import Counter
from functools import lru_cache

from flask import jsonify, render_template, request

import config
from tools.classify_8 import CATEGORIES

INVENTORY = config.BASE_DIR / "data" / "公网IP_八类分类_明细.csv"
AUDIT = INVENTORY.with_name("公网IP_八类分类_实证.json")
STATUSES = {
    "confirmed": "实证吻合",
    "partial": "部分支持",
    "conflict": "证据冲突",
    "insufficient": "证据不足",
    "pending": "待核验",
}
SOURCES = {
    "bind": "有效与历史静态绑定",
    "history": "RADIUS 认证计费",
    "lan": "有线接入台账",
    "device": "纳管设备",
    "bras": "BRAS 会话分配",
    "arp": "ARP 采集",
    "wlan": "无线终端分配",
    "guest": "访客无线接入",
    "edge": "边界 NAT 改写后地址",
    "edge_cluster": "边界 NAT 改写后地址（跨分片复核）",
    "edge_hosts": "边界 NAT 改写后地址（第 1 至 3 类复核）",
    "next": "边界 NAT 改写前地址",
    "iwan": "iWAN NAT 改写后地址",
    "chain": "匹配到的两跳转换连接",
    "chain_retry": "匹配到的两跳转换连接（复查）",
    "flow": "NetFlow 源地址",
}


def verdict(category, evidence):
    def number(source, position=0):
        values = evidence.get(source, ())
        return values[position] if len(values) > position else 0

    binding = number("bind", 3)
    bras = number("bras")
    rotation = max(number("history", 1), number("lan", 1))
    device = number("device")
    edge = max(number("edge"), number("edge_cluster"), number("edge_hosts"))
    shared = max(number("edge", 1), number("iwan", 1),
                 number("edge_cluster", 1), number("edge_hosts", 1)) > 1
    guest = number("guest") or number("lan", 3) or number("history", 3)
    next_hop = number("next")
    translated = edge or number("iwan")
    second = number("chain") or number("chain_retry")
    if category == 8:
        usage = [key for key in ("edge", "iwan", "next", "flow", "history", "lan", "bras", "wlan", "guest", "device")
                 if number(key)]
        if binding or usage:
            return "conflict", "核验窗口内查到使用、转换、纳管或有效绑定，需复核原保留标签及其适用时间。"
        return "insufficient", "抽查窗口未见正向使用记录。需以连续覆盖或地址管理配置确认保留状态。"
    if category in (1, 2, 3) and shared:
        return "conflict", "同一公网地址在一次窗口内由多个不同源地址转换得到，需复核其共享出口角色。"
    if category == 1:
        if device or (binding and not bras and rotation < 2):
            return "conflict", "查到纳管设备或有效静态绑定，需确认动态标签与当前记录的时间是否重合。"
        if bras and binding:
            return "partial", "同时查到 BRAS 分配与有效静态绑定，需核对各自生效时间。"
        if bras:
            return "confirmed", "查到 BRAS 终端直接获配该地址。"
        if rotation > 1:
            return "partial", "查到多个终端用过该地址，需要租期或配置确认地址确实轮换。"
    elif category == 2:
        if bras or device:
            return "conflict", "查到 BRAS 分配或设备纳管记录，需复核静态标签与地址用途。"
        if binding:
            return "confirmed", "查到有效静态绑定。"
        if number("history") or number("lan") or number("flow") or number("wlan"):
            return "partial", "查到地址使用记录，固定分配仍需有效绑定或资产配置支持。"
    elif category == 3:
        if device:
            return "confirmed", "设备采集库中以纳管 IP 出现。"
    elif category == 4:
        if second:
            return "conflict", "同一连接出现了第二跳改写，该地址至少在观测连接中也担任中间层。"
        if edge:
            return "confirmed", "查到该地址作为边界 NAT 的转换结果。"
        if number("iwan"):
            return "partial", "查到 iWAN 转换结果，抽查窗口未核实该地址的边界出口作用。"
    elif category == 5:
        if second:
            return "conflict", "同一连接出现了第二跳改写，原标签的直接出口结论需要复核。"
        if next_hop:
            return "partial", "还查到该地址作为边界改写的输入，需比对同一会话与出口走向。"
        if translated:
            return "partial", "查到该地址作为转换结果，是否直接出网还需出口侧流向或路由证据。"
    elif category == 6:
        if second:
            return "confirmed", "同一协议、地址端口、对端和时间匹配到两跳转换。"
        if number("iwan") and next_hop:
            return "partial", "分别看到一层转换结果及第二层输入，尚未匹配到同一连接。"
        if number("iwan") or next_hop:
            return "partial", "查到一侧转换记录，另一跳或同连接关系仍待确认。"
    elif category == 7:
        if guest and shared:
            return "partial", "查到访客接入与多源改写。两类记录仍需以访客会话或 NAT 规则建立关联。"
        if number("wlan") and guest and not translated:
            return "partial", "查到访客终端直接记录了该公网地址。共享转换未见实证，需区分终端获配和共享 NAT。"
        if guest or translated or number("wlan") or rotation > 1:
            return "partial", "查到访客接入、终端使用或转换的一部分记录，需对照访客会话和 NAT 配置。"
    return "insufficient", "已对照可用数据，观测证据不足以验证所列角色。"


def fingerprint(path):
    try:
        stat = path.stat()
        return stat.st_mtime_ns, stat.st_size
    except FileNotFoundError:
        return None


@lru_cache(maxsize=1)
def load_inventory(inventory_stamp, audit_stamp):
    saved = {}
    raw_inventory = INVENTORY.read_bytes()
    if audit_stamp:
        try:
            candidate = json.loads(AUDIT.read_text(encoding="utf-8"))
            if candidate["source_sha256"] == hashlib.sha256(raw_inventory).hexdigest():
                saved = candidate
        except (KeyError, ValueError, OSError, TypeError):
            pass
    rows = []
    with io.TextIOWrapper(io.BytesIO(raw_inventory), encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        for row in reader:
            ip = row["IP"]
            category = int(row["类别"])
            evidence = saved.get("evidence", {}).get(ip, {})
            result, detail = verdict(category, evidence) if saved else ("pending", "当前分类版本尚无对应的隧道核验结果。")
            rows.append({
                "ip": ip, "category": category, "status": result, "detail": detail,
                "latest": max((v[2] for v in evidence.values() if len(v) > 2), default=""),
                "evidence": evidence,
            })
    rows.sort(key=lambda row: int(ipaddress.IPv4Address(row["ip"])))
    counts = Counter((row["category"], row["status"]) for row in rows)
    return rows, counts, saved


def register_routes(app):
    @app.get("/ip-classification")
    def ip_classification_page():
        index_view = app.view_functions.get("index")
        if index_view is not None:
            return index_view()
        return render_template("ip_classification.html")

    @app.get("/api/ip-classification")
    def ip_classification_api():
        inventory_stamp = fingerprint(INVENTORY)
        if inventory_stamp is None:
            return jsonify(error="项目 data 目录中没有八类公网 IP 明细表。"), 503
        rows, counts, saved = load_inventory(inventory_stamp, fingerprint(AUDIT))
        category = request.args.get("category", 0, type=int)
        page = max(1, request.args.get("page", 1, type=int))
        status = request.args.get("status", "")
        search = request.args.get("q", "").strip()
        if category not in (0, *CATEGORIES) or status not in ("", *STATUSES):
            return jsonify(error="分类或核验状态无效。"), 400
        if search:
            try:
                network = ipaddress.IPv4Network(search, strict=False)
            except ValueError:
                network = None
                if not len(search) <= 15 or not all(char in "0123456789." for char in search):
                    return jsonify(error="请输入 IPv4 地址、前缀或 CIDR 网段。"), 400
        selected = [
            row for row in rows
            if (not category or row["category"] == category)
            and (not status or row["status"] == status)
            and (not search or (ipaddress.IPv4Address(row["ip"]) in network if network else row["ip"].startswith(search)))
        ]
        limit = 30
        page = min(page, max(1, (len(selected) + limit - 1) // limit))
        start = (page - 1) * limit
        coverage = {}
        for source, entry in saved.get("coverage", {}).items():
            if source in SOURCES:
                dates = entry.get("windows", [])
                coverage[source] = {
                    "windows": len(dates),
                    "first": min(dates, default=""),
                    "last": max(dates, default=""),
                    "batches": entry.get("batches"),
                    "completed": entry.get("successful_batches"),
                    "errors": len(entry.get("errors", [])),
                    "since": entry.get("since"),
                }
        return jsonify(
            source_count=len(rows), generated_at=saved.get("generated_at"), coverage=coverage,
            categories=[{"id": code, "name": name, "counts": {s: counts[(code, s)] for s in STATUSES},
                         "total": sum(counts[(code, s)] for s in STATUSES)} for code, name in CATEGORIES.items()],
            statuses=STATUSES, sources=SOURCES, page=page, limit=limit, total=len(selected),
            items=selected[start:start + limit],
        )
