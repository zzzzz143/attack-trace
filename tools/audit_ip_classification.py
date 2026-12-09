"""只读核对八类公网地址。执行时从项目根目录读取配置与清单。"""

from __future__ import annotations

import argparse
import csv
import hashlib
import ipaddress
import json
import re
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

import pymysql
import requests

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT))
import config

CSV_NAME = "公网IP_八类分类_明细.csv"
BEIJING = timezone(timedelta(hours=8))


def click(port, sql, *, threads=2):
    if port == 18001:
        url, user, secret = config.CH_URL, config.CH_USER, config.CH_EXPORT_PASS
    else:
        url, user, secret = config.CH2_URL, config.CH2_USER, config.CH2_PASS
    endpoint = urlparse(url)
    if (endpoint.scheme, endpoint.hostname, endpoint.port, endpoint.username) != ("http", "127.0.0.1", port, None):
        raise RuntimeError("地址与授权的本地隧道不符")
    with requests.Session() as session:
        session.trust_env = False
        response = session.post(
            url, auth=(user, secret), params={"readonly": 1, "max_execution_time": 30, "max_threads": threads},
            data=sql.encode(), timeout=36, allow_redirects=False,
        )
    if not response.ok:
        code = re.search(r"Code: ([0-9]+)", response.text)
        raise RuntimeError(f"ClickHouse HTTP {response.status_code} / {code[1] if code else '?'}")
    return list(csv.reader(response.text.splitlines(), delimiter="\t", quoting=csv.QUOTE_NONE))


def safe_error(error):
    if isinstance(error, RuntimeError):
        return str(error)
    return type(error).__name__


def window_query(port, table, time_column, start, key, qualifier, metrics, *, threads=2):
    stop = start + timedelta(minutes=5)
    rows = click(port, f"""
        SELECT toString({key}), {metrics}, max({time_column})
        FROM {table}
        WHERE {time_column} >= '{start:%Y-%m-%d %H:%M:%S}'
          AND {time_column} < '{stop:%Y-%m-%d %H:%M:%S}'
          AND ({qualifier})
        GROUP BY {key} LIMIT 100001 FORMAT TSV""", threads=threads)
    if len(rows) >= 100001:
        raise RuntimeError("地址分组超过查询上限")
    return rows


def network_filter(column, networks, *, ip_type=False):
    ranges = []
    for network in networks:
        first = network.network_address
        last = network.broadcast_address
        if ip_type:
            first, last = f"toIPv4('{first}')", f"toIPv4('{last}')"
        else:
            first, last = int(first), int(last)
        ranges.append(f"({column} BETWEEN {first} AND {last})")
    return " OR ".join(ranges) or "0"


def windows():
    selected = [
        ("2026-11-02", "10:15"), ("2026-11-02", "21:05"),
        ("2026-11-03", "08:45"), ("2026-11-03", "14:30"),
        ("2026-11-04", "11:30"), ("2026-11-04", "18:05"),
        ("2026-11-05", "09:15"), ("2026-11-05", "20:30"),
        ("2026-11-06", "12:15"), ("2026-11-08", "16:30"),
    ]
    today = datetime.now(BEIJING).date()
    for ago in (1, 2, 4, 7):
        date = (today - timedelta(days=ago)).isoformat()
        selected.extend((date, point) for point in ("09:05", "15:15", "20:30"))
    return sorted(set(datetime.fromisoformat(f"{date} {point}") for date, point in selected))


def logs(sources, times, data, coverage, *, focused=False):
    networks = tuple(ipaddress.collapse_addresses(ipaddress.IPv4Address(ip) for ip in sources))
    # 使用已有表中可过滤的校内 /16 范围，结果仍与地址清单逐条比对。
    networks = sorted({network.supernet(new_prefix=16) if network.prefixlen > 16 else network for network in networks})
    specs = {
        "edge": ("nat_logs_local", "timestamp", "nat_address", "source_address"),
        "next": ("nat_logs_local", "timestamp", "source_address", "nat_address"),
        "iwan": ("iwan_flow_local", "start_time", "nat_ip", "src_ip"),
        "flow": ("flow_logs_local", "start_time", "source_ip", None),
    }
    for which, (table, time_column, key, peer) in specs.items():
        eligible = network_filter(key, networks, ip_type=True)
        if which in ("edge", "next", "iwan"):
            eligible = f"({network_filter(key, networks, ip_type=True)}) AND {key} != {peer}"
        metric = f"count(), uniq({peer})" if peer else "count(), 0"
        if focused and which in ("edge", "next"):
            interesting = sorted(ip for ip, category in sources.items() if category in (4, 5, 6, 7, 8))
            ip_list = ",".join(f"toIPv4('{ip}')" for ip in interesting)
            if which == "edge":
                eligible = f"nat_address IN ({ip_list}) AND nat_address != source_address"
            else:
                final_ips = ",".join(f"toIPv4('{ip}')" for ip, category in sources.items() if category in (4, 5))
                eligible = (f"nat_address IN ({final_ips}) AND source_address IN ({ip_list}) "
                            "AND source_address != nat_address")
        status = {"windows": [], "errors": []}
        coverage[which] = status
        for start in times:
            try:
                rows = window_query(18001, "logs_db." + table, time_column, start, key, eligible, metric,
                                    threads=4 if focused else 2)
            except Exception as error:
                status["errors"].append([str(start), safe_error(error)])
                continue
            status["windows"].append(str(start))
            for ip, count, peers, latest in rows:
                if ip in sources:
                    e = data[ip].setdefault(which, [0, 0, "", 0, []])
                    e[0] += int(count)
                    e[1] = max(e[1], int(peers))
                    e[2] = max(e[2], latest)
                    if which in ("iwan", "next"):
                        e[4].append(str(start))
        print(f"{which}: {len(status['windows'])} 个窗口成功，{len(status['errors'])} 个失败", flush=True)


def radius_connect():
    if (config.DB_HOST, config.DB_PORT, config.DB_NAME) != ("127.0.0.1", 13306, "radiusview"):
        raise RuntimeError("地址与授权的本地隧道不符")
    return pymysql.connect(
        host=config.DB_HOST, port=config.DB_PORT, user=config.DB_USER, password=config.DB_PASS,
        database=config.DB_NAME, connect_timeout=6, read_timeout=27,
    )


def radius_audit(sources, data, coverage):
    since = (datetime.now(BEIJING) - timedelta(days=21)).strftime("%Y-%m-%d %H:%M:%S")
    specs = {
        "bind": (
            "wlt_maps FORCE INDEX (idx_wlt_maps_ip)", "ip", "1",
            "count(*), count(DISTINCT NULLIF(mac,'')), max(last_update), "
            "sum(deleted_at IS NULL AND expired = 0), "
            "max(CASE WHEN deleted_at IS NULL AND expired = 0 THEN start_time END)",
        ),
        "history": (
            "host_histories FORCE INDEX (idx_host_histories_ipv4)", "ipv4",
            "deleted_at IS NULL AND last_time >= %s",
            "count(*), count(DISTINCT NULLIF(mac,'')), max(last_time), "
            "sum(locate('guest',lower(coalesce(domain,'')))>0 OR locate('guset',lower(coalesce(domain,'')))>0), NULL",
        ),
        "lan": (
            "lan_statuses FORCE INDEX (idx_lan_statuses_ip)", "ip",
            "deleted_at IS NULL AND last_time >= %s",
            "count(*), count(DISTINCT NULLIF(mac,'')), max(last_time), sum(vlan = '195'), NULL",
        ),
    }
    addresses = list(sources)
    batches = [addresses[i:i + 480] for i in range(0, len(addresses), 480)]
    for which, (table, key, cond, metrics) in specs.items():
        status = {"batches": len(batches), "successful_batches": 0, "errors": [], "since": since if "%s" in cond else None}
        coverage[which] = status
        for i, batch in enumerate(batches, 1):
            try:
                with radius_connect() as connection, connection.cursor() as cur:
                    cur.execute("START TRANSACTION READ ONLY")
                    markers = ",".join(["%s"] * len(batch))
                    cur.execute(f"SELECT {key}, {metrics} FROM {table} "
                                f"WHERE {key} IN ({markers}) AND {cond} GROUP BY {key} LIMIT 481",
                                batch + ([since] if "%s" in cond else []))
                    rows = cur.fetchall()
            except Exception as error:
                status["errors"].append([i, safe_error(error)])
                if i == 3 and status["successful_batches"] == 0:
                    break
                continue
            status["successful_batches"] += 1
            for ip, count, macs, latest, extra, date in rows:
                if ip in sources:
                    data[ip][which] = [int(count), int(macs), str(latest or ""), int(extra or 0), str(date or "")]
        print(f"{which}: {status['successful_batches']}/{len(batches)} 批成功", flush=True)


def device_audit(sources, data, coverage):
    specs = {
        "device": ("device_info", "device_ip", "1", "count(), 0"),
        "bras": ("bras_user_info", "value", "path = 'ip_address'", "count(), uniq(key)"),
        "arp": ("arp_table", "key", "path = 'mac'", "count(), uniq(value)"),
    }
    for which, (table, key, qualifier, metrics) in specs.items():
        status = {"windows": [], "errors": []}
        coverage[which] = status
        try:
            limit = click(18002, f"""
                SELECT toString(max(max_time)) FROM system.parts
                WHERE active AND database = 'netdev' AND table = '{table}' FORMAT TSV""")
            latest = datetime.fromisoformat(limit[0][0])
            if latest.year <= 1970:
                raise RuntimeError("无可用分区")
        except Exception as error:
            status["errors"].append(["metadata", safe_error(error)])
            continue
        points = [latest - timedelta(minutes=lag) for lag in (4, 19, 34, 59)]
        recent = windows()[-7:]
        points.extend(recent)
        for start in sorted(set(points)):
            try:
                rows = window_query(18002, "netdev." + table, "collection_time", start, key, qualifier, metrics)
            except Exception as error:
                status["errors"].append([str(start), safe_error(error)])
                continue
            status["windows"].append(str(start))
            for ip, count, peers, newest in rows:
                if ip in sources:
                    e = data[ip].setdefault(which, [0, 0, ""])
                    e[0] += int(count)
                    e[1] = max(e[1], int(peers))
                    e[2] = max(e[2], newest)
        print(f"{which}: {len(status['windows'])} 个窗口成功，{len(status['errors'])} 个失败", flush=True)


def wireless_audit(sources, data, coverage):
    for code in ("wlan", "guest"):
        coverage[code] = {"windows": [], "errors": []}
    latest, = click(18002, """
        SELECT toString(max(max_time)) FROM system.parts
        WHERE active AND database='netdev' AND table='ac_client_info' FORMAT TSV""")
    end = datetime.fromisoformat(latest[0])
    points = windows()[-9:] + [end - timedelta(minutes=lag) for lag in (4, 19, 39, 59)]
    for start in points:
        stop = start + timedelta(minutes=5)
        try:
            rows = click(18002, f"""
                SELECT ip, count(), countIf(vlan='195' OR positionCaseInsensitive(ssid,'guest') > 0
                    OR positionCaseInsensitive(ssid,'guset') > 0), max(collected)
                FROM (
                    SELECT maxIf(value, path='ip_address') AS ip, maxIf(value, path='vlan_id') AS vlan,
                        maxIf(value, path='ssid') AS ssid, max(collection_time) AS collected
                    FROM netdev.ac_client_info
                    WHERE collection_time >= '{start:%Y-%m-%d %H:%M:%S}'
                      AND collection_time < '{stop:%Y-%m-%d %H:%M:%S}'
                      AND path IN ('ip_address','vlan_id','ssid')
                    GROUP BY device_ip, key, collection_time
                ) WHERE ip != '' GROUP BY ip LIMIT 100001 FORMAT TSV""")
            if len(rows) >= 100001:
                raise RuntimeError("地址分组超过查询上限")
        except Exception as error:
            for code in ("wlan", "guest"):
                coverage[code]["errors"].append([str(start), safe_error(error)])
            continue
        for code in ("wlan", "guest"):
            coverage[code]["windows"].append(str(start))
        for ip, observations, guest, seen in rows:
            if ip not in sources:
                continue
            for code, count in (("wlan", observations), ("guest", guest)):
                if int(count):
                    entry = data[ip].setdefault(code, [0, 0, ""])
                    entry[0] += int(count)
                    entry[2] = max(entry[2], seen)
    print(f"wlan: {len(coverage['wlan']['windows'])} 个窗口成功", flush=True)


def chain_audit(sources, data, coverage, remaining=None):
    status = {"windows": [], "errors": []}
    role = "chain" if remaining is None else "chain_retry"
    coverage[role] = status
    middle = tuple(ipaddress.ip_network(net) for net in config.NAT_MIDDLE_CIDRS)
    direct = tuple(ipaddress.ip_network(net) for net in config.NAT_DIRECT_EGRESS_CIDRS)
    second_input = network_filter("source_address", middle + direct, ip_type=True)
    first_output = network_filter("nat_ip", middle + direct, ip_type=True)
    if remaining is not None:
        if not remaining:
            return
        second_input = "source_address IN (" + ",".join(f"toIPv4('{ip}')" for ip in sorted(remaining)) + ")"
        first_output = second_input.replace("source_address", "nat_ip", 1)
    final_addresses = sorted(ip for ip, kind in sources.items() if kind in (4, 5))
    final_output = ",".join(f"toIPv4('{ip}')" for ip in final_addresses)
    points = windows()[0:8:3] + windows()[-5::2]
    if remaining is not None:
        points = [windows()[1], windows()[6], windows()[7], windows()[-2]]
    for start in points:
        stop = start + timedelta(minutes=5)
        try:
            rows = click(18001, f"""
                SELECT toString(b.source_address),
                       uniq(tuple(b.source_port,b.destination_address,b.destination_port,b.protocol_number)),
                       max(b.timestamp)
                FROM logs_db.nat_logs_local AS b
                INNER JOIN (
                    SELECT nat_ip, nat_port, dest_ip, dest_port, protocol, start_time, end_time
                    FROM logs_db.iwan_flow_local
                    PREWHERE start_time >= '{start:%Y-%m-%d %H:%M:%S}'
                      AND start_time < '{stop:%Y-%m-%d %H:%M:%S}'
                    WHERE ({first_output}) AND src_ip != nat_ip AND nat_port != 0 AND protocol IN (6,17)
                    LIMIT {100 if remaining is not None else 60} BY nat_ip LIMIT 40000
                ) AS a ON b.source_address=a.nat_ip AND b.source_port=a.nat_port
                    AND b.destination_address=a.dest_ip AND b.destination_port=a.dest_port
                    AND b.protocol_number=a.protocol
                PREWHERE toYYYYMMDD(b.timestamp) = {start:%Y%m%d}
                    AND b.nat_address IN ({final_output})
                    AND b.timestamp >= '{start:%Y-%m-%d %H:%M:%S}'
                    AND b.timestamp < '{stop:%Y-%m-%d %H:%M:%S}'
                WHERE ({second_input}) AND b.source_address != b.nat_address
                    AND b.timestamp BETWEEN least(a.start_time,a.end_time) - 60
                                        AND greatest(a.start_time,a.end_time) + 60
                GROUP BY b.source_address LIMIT 1000 FORMAT TSV""", threads=4)
        except Exception as error:
            status["errors"].append([str(start), safe_error(error)])
            continue
        status["windows"].append(str(start))
        for ip, count, seen in rows:
            if ip in sources:
                entry = data[ip].setdefault(role, [0, 0, ""])
                entry[0] += int(count)
                entry[2] = max(entry[2], seen)
    print(f"chain: {len(status['windows'])} 个窗口成功，{len(status['errors'])} 个失败", flush=True)


def boundary_checks(sources, data, coverage):
    points = [windows()[6], windows()[-1]]
    for key, roles, table, batch_size in (
        ("edge_cluster", {4, 5}, "logs_db.nat_logs", 3500),
        ("edge_hosts", {1, 2, 3}, "logs_db.nat_logs_local", 3500),
    ):
        addresses = sorted(ip for ip, role in sources.items() if role in roles)
        addresses.sort(key=ipaddress.IPv4Address)
        batches = [addresses[i:i + batch_size] for i in range(0, len(addresses), batch_size)]
        status = {"windows": [], "errors": [], "batches": len(batches) * len(points), "successful_batches": 0}
        coverage[key] = status
        for start in points:
            completed = 0
            for batch_index, batch in enumerate(batches, 1):
                ip_list = ",".join(f"toIPv4('{ip}')" for ip in batch)
                try:
                    rows = window_query(18001, table, "timestamp", start, "nat_address",
                                        f"nat_address IN ({ip_list}) AND nat_address != source_address",
                                        "count(), uniq(source_address)", threads=4)
                except Exception as error:
                    status["errors"].append([str(start), batch_index, safe_error(error)])
                    continue
                completed += 1
                status["successful_batches"] += 1
                for ip, count, peers, seen in rows:
                    entry = data[ip].setdefault(key, [0, 0, ""])
                    entry[0] += int(count)
                    entry[1] = max(entry[1], int(peers))
                    entry[2] = max(entry[2], seen)
            if completed == len(batches):
                status["windows"].append(str(start))
        print(f"{key}: {status['successful_batches']}/{status['batches']} 批成功", flush=True)


def read_source(path):
    rows = {}
    with path.open(encoding="utf-8-sig", newline="") as file:
        for row in csv.DictReader(file):
            ip = str(ipaddress.IPv4Address(row["IP"]))
            category = int(row["类别"])
            if ip in rows or category not in range(1, 9):
                raise ValueError("分类表存在重复地址或无效类别")
            rows[ip] = category
    return rows


def merge_phases(paths):
    base = ROOT / "data" / CSV_NAME
    digest = hashlib.sha256(base.read_bytes()).hexdigest()
    source_count = len(read_source(base))
    merged = {"source_sha256": digest, "source_count": source_count, "generated_at": "",
              "evidence": defaultdict(dict), "coverage": {}}
    for path in paths:
        part = json.loads(path.read_text(encoding="utf-8"))
        if part["source_sha256"] != digest or part["source_count"] != source_count:
            raise ValueError(f"核验结果对应不同版本的分类表：{path.name}")
        merged["generated_at"] = max(merged["generated_at"], part["generated_at"])
        duplicate_sources = merged["coverage"].keys() & part["coverage"].keys()
        if duplicate_sources:
            raise ValueError("重复的核验来源：" + ", ".join(sorted(duplicate_sources)))
        merged["coverage"].update(part["coverage"])
        for ip, evidence in part["evidence"].items():
            merged["evidence"][ip].update(evidence)
    return merged


def collect(data_dir, phase, prior=None):
    path = data_dir / CSV_NAME
    before = hashlib.sha256(path.read_bytes()).hexdigest()
    sources = read_source(path)
    points = windows()
    results = defaultdict(dict)
    coverage = {}
    remaining = None
    if prior is not None:
        previous = json.loads(prior.read_text(encoding="utf-8"))
        if previous["source_sha256"] != before:
            raise ValueError("上一次核验对应不同版本的分类表")
        remaining = {ip for ip, kind in sources.items() if kind == 6 and "chain" not in previous["evidence"].get(ip, {})}
    with ThreadPoolExecutor(max_workers=3) as pool:
        jobs = []
        if phase in ("all", "core"):
            jobs.extend((pool.submit(radius_audit, sources, results, coverage),
                         pool.submit(device_audit, sources, results, coverage),
                         pool.submit(wireless_audit, sources, results, coverage)))
        if phase in ("all", "chain"):
            jobs.append(pool.submit(chain_audit, sources, results, coverage, remaining))
        if phase in ("all", "boundary"):
            jobs.append(pool.submit(boundary_checks, sources, results, coverage))
        if phase in ("all", "logs"):
            selected = [points[0], points[6], *points[-3:]]
            jobs.append(pool.submit(logs, sources, selected, results, coverage, focused=True))
        for job in as_completed(jobs):
            job.result()
    if before != hashlib.sha256(path.read_bytes()).hexdigest():
        raise RuntimeError("核对期间分类表已变更")
    return before, sources, dict(results), coverage


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--collect", type=Path, required=True, help="写入逐地址证据的 JSON 路径")
    parser.add_argument("--phase", choices=("all", "core", "logs", "chain", "boundary"), default="all",
                        help="核验阶段。默认查询全部数据源")
    parser.add_argument("--retry-of", type=Path, help="重新核对先前未匹配的第 6 类地址")
    parser.add_argument("--merge", nargs="+", type=Path, help="合并同版本且来源互异的分阶段结果")
    args = parser.parse_args()
    if args.retry_of and args.phase != "chain":
        parser.error("--retry-of 需要 --phase chain")
    if args.merge:
        output = merge_phases(args.merge)
    else:
        digest, sources, results, coverage = collect(ROOT / "data", args.phase, args.retry_of)
        output = {"source_sha256": digest, "generated_at": datetime.now(BEIJING).isoformat(timespec="seconds"),
                  "source_count": len(sources), "evidence": results, "coverage": coverage}
    temporary = args.collect.with_suffix(".tmp")
    temporary.write_text(json.dumps(output, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    temporary.replace(args.collect)
    print(f"覆盖 {output['source_count']} 个地址，{len(output['evidence'])} 个地址查到正向记录", flush=True)


if __name__ == "__main__":
    main()
