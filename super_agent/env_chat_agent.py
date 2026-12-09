# -*- coding: utf-8 -*-
"""Zero-Prior Dynamic Datasource Registry & Conversational Exploration Agent (`env_chat_agent.py`).

Design Philosophy (True Zero-Prior Portability):
  - Assumes NOTHING beforehand about how many servers exist (0, 1, 2, or N), what database
    engines are deployed (ClickHouse, MySQL/MariaDB, PostgreSQL, SQLite, or local CSV/JSONL/log
    files), what table/column names exist, or what IP blocks belong to the network.
  - Provides generic, read-only exploration primitives so an LLM Agent (via DeepSeek Harness,
    Claude-Code, or built-in chat) can freely discover, connect, sample, hypothesize, query,
    and dialogue with the operator to compile `data/environment_profile.json` from scratch.
"""

from __future__ import annotations

import csv
import json
import os
import re
import sqlite3
import time
from pathlib import Path
from typing import Any

import pymysql
import requests

import config
import utils
from super_agent.environment import EnvDiscoveryAgent
from super_agent.tools import OPENAI_TOOL_SCHEMAS, ToolExecutionResult, execute_tool

DATASOURCES_FILE = Path(config.BASE_DIR) / "data" / "datasources_registry.json"

_FORBIDDEN_SQL = re.compile(
    r"\b(insert|update|delete|drop|alter|truncate|create|grant|revoke|attach|detach|optimize|kill|system|pragma)\b"
    r"|into\s+(outfile|dumpfile)\b"
    r"|\bload_file\s*\("
    r"|\b(url|file|remote|remoteSecure|mysql|postgresql|jdbc|odbc|hdfs|s3|executable|input)\s*\(",
    re.I,
)

# 仅保存在当前进程内存中的动态注册凭据（严禁把数据库明文密码写入磁盘 JSON 暴露给读文件工具！）
_SESSION_PASSWORDS: dict[str, str] = {}


# --------------------------------------------------------------------------
# Generic Zero-Prior Datasource Registry (0 .. N arbitrary endpoints/files)
# --------------------------------------------------------------------------
def _load_registered_datasources() -> dict[str, dict[str, Any]]:
    """Load persisted dynamic datasources, or passively scan generic env/files without role assumptions."""
    reg: dict[str, dict[str, Any]] = {}
    if DATASOURCES_FILE.is_file():
        try:
            saved = json.loads(DATASOURCES_FILE.read_text(encoding="utf-8"))
            if isinstance(saved, dict):
                reg.update(saved)
        except (OSError, ValueError):
            pass

    # Passive generic scan of environment/.env variables (no business role assumed: labeled ds_http_*, ds_sql_*)
    env_map: dict[str, str] = {}
    env_file = Path(config.BASE_DIR) / ".env"
    if env_file.is_file():
        for raw in env_file.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if line and not line.startswith("#") and "=" in line:
                k, _, v = line.partition("=")
                env_map[k.strip()] = v.strip().strip("'\"")
    for k, v in os.environ.items():
        if any(k.startswith(p) for p in ("DATASOURCE_", "CH", "DB_", "MYSQL_", "PG_", "CLICKHOUSE_")):
            env_map.setdefault(k, v)

    # Detect generic HTTP SQL endpoints (e.g. ClickHouse / Doris HTTP) from env or config if reachable
    candidates_http = []
    for k, v in sorted(env_map.items()):
        if k.endswith("_URL") and v.startswith(("http://", "https://")):
            prefix = k[:-4]
            candidates_http.append((
                f"endpoint_{prefix.lower()}",
                v,
                env_map.get(f"{prefix}_USER", "default"),
                env_map.get(f"{prefix}_PASS", ""),
            ))
    if not candidates_http:
        # Check if any unlabelled local tunnel ports in config happen to be open right now
        for idx, (u_url, u_usr, u_pwd) in enumerate([
            (config.CH_URL, config.CH_USER, config.CH_PASS),
            (config.CH2_URL, config.CH2_USER, config.CH2_PASS),
        ], 1):
            if u_url:
                candidates_http.append((f"endpoint_http_{idx}", u_url, u_usr, u_pwd))

    for alias, url, usr, pwd in candidates_http:
        if alias not in reg:
            reg[alias] = {
                "alias": alias,
                "driver": "clickhouse_http",
                "endpoint": url,
                "user": usr,
                "password": pwd,
                "database": "",
                "inferred_role": "unprobed",
                "_ephemeral_env": True,
            }
        elif not reg[alias].get("password") and pwd:
            reg[alias]["password"] = pwd

    # Detect generic MySQL/MariaDB TCP endpoint if present
    db_host = env_map.get("DB_HOST") or config.DB_HOST
    try:
        db_port = int(env_map.get("DB_PORT") or config.DB_PORT or 3306)
    except (TypeError, ValueError):
        db_port = 3306
    if db_host and "endpoint_tcp_sql" not in reg:
        reg["endpoint_tcp_sql"] = {
            "alias": "endpoint_tcp_sql",
            "driver": "mysql",
            "endpoint": f"{db_host}:{db_port}",
            "host": db_host,
            "port": db_port,
            "user": env_map.get("DB_USER") or config.DB_USER,
            "password": env_map.get("DB_PASS") or config.DB_PASS,
            "database": env_map.get("DB_NAME") or config.DB_NAME,
            "inferred_role": "unprobed",
            "_ephemeral_env": True,
        }
    elif "endpoint_tcp_sql" in reg and not reg["endpoint_tcp_sql"].get("password"):
        reg["endpoint_tcp_sql"]["password"] = env_map.get("DB_PASS") or config.DB_PASS

    # Detect local SQLite databases in workspace
    for db_p in sorted(Path(config.BASE_DIR).glob("*.db")):
        alias = f"local_sqlite_{db_p.stem}"
        if alias not in reg:
            reg[alias] = {
                "alias": alias,
                "driver": "sqlite",
                "endpoint": str(db_p.resolve()),
                "inferred_role": "unprobed",
                "_ephemeral_env": True,
            }

    for alias, item in reg.items():
        if alias in _SESSION_PASSWORDS and not item.get("password"):
            item["password"] = _SESSION_PASSWORDS[alias]

    return reg


def _save_registered_datasources(reg: dict[str, dict[str, Any]]) -> None:
    # 仅持久化用户手动注册的数据源元数据，且剥离明文密码（密码仅留驻进程内存或环境变量）
    persisted: dict[str, dict[str, Any]] = {}
    for alias, ds in reg.items():
        if ds.get("_ephemeral_env"):
            continue
        clean = {k: v for k, v in ds.items() if k not in ("password", "_ephemeral_env")}
        persisted[alias] = clean
    utils.ensure_dir(DATASOURCES_FILE.parent)
    DATASOURCES_FILE.write_text(json.dumps(persisted, ensure_ascii=False, indent=2), encoding="utf-8")


def _mask_ds(ds: dict[str, Any]) -> dict[str, Any]:
    out = {k: v for k, v in ds.items() if not k.startswith("_")}
    if out.get("password"):
        out["password"] = "***"
    return out


def _exec_on_ds(ds: dict[str, Any], sql: str, timeout: float = 25.0) -> list[list[str]]:
    driver = ds.get("driver", "")
    if driver == "clickhouse_http":
        q = sql.strip().rstrip(";")
        if "format " not in q.lower():
            q = f"{q} FORMAT TSV"
        params = {
            "readonly": "1",
            "max_result_rows": "200",
            "result_overflow_mode": "break",
        }
        if ds.get("user"):
            params["user"] = ds["user"]
        if ds.get("password"):
            params["password"] = ds["password"]
        if ds.get("database"):
            params["database"] = ds["database"]
        resp = requests.post(ds["endpoint"], params=params, data=q.encode("utf-8"), timeout=timeout)
        resp.raise_for_status()
        txt = resp.text.strip()
        return [line.split("\t") for line in txt.splitlines()[:200]] if txt else []

    if driver == "mysql":
        host = ds.get("host") or str(ds["endpoint"]).split(":")[0]
        port = int(ds.get("port") or (str(ds["endpoint"]).split(":")[1] if ":" in str(ds["endpoint"]) else 3306))
        conn = pymysql.connect(
            host=host,
            port=port,
            user=ds.get("user") or "root",
            password=ds.get("password") or "",
            database=ds.get("database") or None,
            connect_timeout=int(min(timeout, 15)),
            read_timeout=int(timeout),
            charset="utf8mb4",
        )
        try:
            with conn.cursor() as cur:
                cur.execute("SET SESSION TRANSACTION READ ONLY")
                cur.execute(sql)
                return [[str(c) if c is not None else "" for c in row] for row in cur.fetchmany(200)]
        finally:
            conn.close()

    if driver == "sqlite":
        p = Path(str(ds["endpoint"])).resolve()
        if not p.is_file():
            raise FileNotFoundError(f"SQLite file does not exist: {p}")
        conn = sqlite3.connect(f"{p.as_uri()}?mode=ro", uri=True, timeout=timeout)
        try:
            cur = conn.execute(sql)
            return [[str(c) if c is not None else "" for c in row] for row in cur.fetchmany(200)]
        finally:
            conn.close()

    raise ValueError(f"Unsupported datasource driver: {driver}")


# --------------------------------------------------------------------------
# Zero-Prior Exploration Tools (No assumed server count, table names, or roles!)
# --------------------------------------------------------------------------
def env_tool_discover_endpoints() -> ToolExecutionResult:
    """Passively detect reachable raw endpoints or local data files without assuming their semantics."""
    t0 = time.time()
    reg = _load_registered_datasources()
    probed = []
    for alias, ds in sorted(reg.items()):
        status = "UNKNOWN"
        server_banner = ""
        try:
            if ds["driver"] == "clickhouse_http":
                r = _exec_on_ds(ds, "SELECT hostName(), version()", timeout=5.0)
                status = "REACHABLE"
                server_banner = f"ClickHouse {r[0][1]} @ {r[0][0]}" if r and len(r[0]) >= 2 else "ClickHouse HTTP"
            elif ds["driver"] == "mysql":
                r = _exec_on_ds(ds, "SELECT VERSION(), DATABASE()", timeout=5.0)
                status = "REACHABLE"
                server_banner = f"MySQL/MariaDB {r[0][0]} (db={r[0][1]})" if r and r[0] else "MySQL/MariaDB"
            elif ds["driver"] == "sqlite":
                status = "REACHABLE" if Path(ds["endpoint"]).is_file() else "MISSING"
                server_banner = f"SQLite file ({Path(ds['endpoint']).name})"
        except Exception as exc:  # noqa: BLE001
            status = f"UNREACHABLE ({type(exc).__name__})"

        item = _mask_ds(ds)
        item["connectivity"] = status
        item["banner"] = server_banner
        probed.append(item)

    # Also list any local CSV/TSV/JSONL files in data/ if present (excluding internal config/registry JSONs)
    data_files = []
    data_dir = Path(config.BASE_DIR) / "data"
    excluded_meta = {"datasources_registry.json", "environment_profile.json"}
    if data_dir.is_dir():
        for fp in sorted(data_dir.iterdir())[:20]:
            if fp.is_file() and fp.name not in excluded_meta and fp.suffix.lower() in (".csv", ".tsv", ".json", ".jsonl", ".txt"):
                data_files.append({"file": f"data/{fp.name}", "size_kb": round(fp.stat().st_size / 1024, 1)})

    reachable_cnt = sum(1 for x in probed if x["connectivity"] == "REACHABLE")
    summary = (
        f"发现 {len(probed)} 个候选数据端点（其中 {reachable_cnt} 个当前可达，语义角色均待探索）及 {len(data_files)} 个本地数据文件。"
        if probed or data_files
        else "当前未检测到任何已配置的数据源；请向用户询问数据库连接地址、凭据或日志文件路径，再调用 register_datasource 接入。"
    )
    return ToolExecutionResult(
        tool_name="discover_raw_endpoints",
        ok=True,
        summary=summary,
        data={"endpoints": probed, "local_files": data_files},
        elapsed_ms=(time.time() - t0) * 1000,
    )


def env_tool_register_datasource(
    alias: str,
    driver: str,
    endpoint: str,
    user: str = "",
    password: str = "",
    database: str = "",
) -> ToolExecutionResult:
    """Dynamically connect a new database endpoint provided by the user during conversation."""
    t0 = time.time()
    clean_alias = re.sub(r"[^a-zA-Z0-9_-]", "_", alias.strip()) or f"ds_{int(time.time())}"
    drv = driver.strip().lower()
    if drv in ("mariadb", "mysql"):
        drv = "mysql"
    elif drv in ("clickhouse", "ch", "clickhouse_http"):
        drv = "clickhouse_http"
    elif drv in ("sqlite", "sqlite3"):
        drv = "sqlite"
    else:
        return ToolExecutionResult("register_datasource", False, f"不支持的驱动 `{driver}`（支持 clickhouse_http / mysql / sqlite）")

    ep_clean = endpoint.strip()
    if drv == "sqlite":
        sp = Path(ep_clean).resolve()
        ws_root = Path(config.BASE_DIR).resolve()
        try:
            sp.relative_to(ws_root)
        except ValueError:
            return ToolExecutionResult("register_datasource", False, "安全护栏拦截：SQLite 文件必须位于当前工作区目录内")
        if not sp.is_file():
            return ToolExecutionResult("register_datasource", False, f"SQLite 文件不存在: `{ep_clean}`")
        ep_clean = str(sp)
    elif drv == "clickhouse_http" and not ep_clean.startswith(("http://", "https://")):
        return ToolExecutionResult("register_datasource", False, "ClickHouse HTTP 端点必须以 http:// 或 https:// 开头")

    reg = _load_registered_datasources()
    if password:
        _SESSION_PASSWORDS[clean_alias] = password
    entry: dict[str, Any] = {
        "alias": clean_alias,
        "driver": drv,
        "endpoint": ep_clean,
        "user": user,
        "password": password,
        "database": database,
        "inferred_role": "unprobed",
    }
    try:
        test_q = "SELECT 1" if drv != "sqlite" else "SELECT sqlite_version()"
        _exec_on_ds(entry, test_q, timeout=8.0)
    except Exception as exc:  # noqa: BLE001
        return ToolExecutionResult("register_datasource", False, f"连接 `{endpoint}` 失败: {type(exc).__name__}: {exc}")

    reg[clean_alias] = entry
    _save_registered_datasources(reg)
    return ToolExecutionResult(
        tool_name="register_datasource",
        ok=True,
        summary=f"数据源 `{clean_alias}` ({drv} @ {endpoint}) 连接验证成功并已注册，可继续枚举其库表。",
        data={"datasource": _mask_ds(entry)},
        elapsed_ms=(time.time() - t0) * 1000,
    )


def env_tool_list_tables(datasource: str = "all") -> ToolExecutionResult:
    """Agnostically list schemas/databases and tables on any registered datasource(s)."""
    t0 = time.time()
    reg = _load_registered_datasources()
    target = (datasource or "all").strip()
    selected = reg if target == "all" else ({target: reg[target]} if target in reg else {})
    if not selected:
        return ToolExecutionResult(
            "list_databases_and_tables",
            False,
            f"未找到数据源标识 `{target}`；请先调用 `discover_raw_endpoints` 查看可用标识或调用 `register_datasource` 注册新库。",
        )

    out: dict[str, Any] = {}
    for alias, ds in selected.items():
        try:
            drv = ds["driver"]
            if drv == "clickhouse_http":
                rows = _exec_on_ds(
                    ds,
                    """SELECT database, name, engine, total_rows
                       FROM system.tables
                       WHERE database NOT IN ('system', 'INFORMATION_SCHEMA', 'information_schema')
                       ORDER BY database, total_rows DESC LIMIT 80""",
                )
                out[alias] = [
                    {"schema": r[0], "table": r[1], "engine": r[2], "rows": r[3]}
                    for r in rows if len(r) >= 4
                ]
            elif drv == "mysql":
                rows = _exec_on_ds(
                    ds,
                    "SELECT table_schema, table_name, table_rows FROM information_schema.tables "
                    "WHERE table_schema NOT IN ('information_schema','performance_schema','mysql','sys') "
                    "ORDER BY table_rows DESC LIMIT 80",
                )
                out[alias] = [
                    {"schema": r[0], "table": r[1], "approx_rows": r[2]}
                    for r in rows if len(r) >= 3
                ]
            elif drv == "sqlite":
                rows = _exec_on_ds(
                    ds,
                    "SELECT name, type FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%'",
                )
                out[alias] = [{"table": r[0], "type": r[1]} for r in rows if len(r) >= 2]
        except Exception as exc:  # noqa: BLE001
            out[alias] = {"error": f"{type(exc).__name__}: {exc}"}

    counts = {k: (len(v) if isinstance(v, list) else "error") for k, v in out.items()}
    return ToolExecutionResult(
        tool_name="list_databases_and_tables",
        ok=True,
        summary=f"已完成数据源对象枚举：{counts}",
        data=out,
        elapsed_ms=(time.time() - t0) * 1000,
    )


def env_tool_inspect_schema(datasource: str, table: str) -> ToolExecutionResult:
    """Inspect columns, types, latest timestamp (auto-detected), and sample rows of any table."""
    t0 = time.time()
    reg = _load_registered_datasources()
    if datasource not in reg:
        return ToolExecutionResult("inspect_table_schema", False, f"未知数据源 `{datasource}`，请先调用 `discover_raw_endpoints`。")
    ds = reg[datasource]
    tbl = re.sub(r"[^a-zA-Z0-9_.]", "", str(table or "").strip())
    if not tbl:
        return ToolExecutionResult("inspect_table_schema", False, "表名不能为空")

    drv = ds["driver"]
    col_defs: list[dict[str, str]] = []
    sample: list[list[str]] = []
    latest_ts = ""

    try:
        if drv == "clickhouse_http":
            cols = _exec_on_ds(ds, f"DESCRIBE TABLE {tbl}")
            col_defs = [{"name": c[0], "type": c[1]} for c in cols[:50] if len(c) >= 2]
            # Auto-detect partition max_time via system.parts (O(1), safe on 10B+ row tables!)
            db_part, _, t_part = tbl.partition(".")
            if t_part:
                p_max = _exec_on_ds(
                    ds,
                    f"SELECT toString(max(max_time)) FROM system.parts WHERE active AND database='{db_part}' AND table='{t_part}'",
                )
                if p_max and p_max[0] and not p_max[0][0].startswith("1970-"):
                    latest_ts = p_max[0][0]
            # Safe 2-row sample anchored to latest_ts if time column exists
            ts_col = next((c["name"] for c in col_defs if "DateTime" in c["type"] or "Date" in c["type"]), "")
            if ts_col and latest_ts:
                sample = _exec_on_ds(
                    ds,
                    f"SELECT * FROM {tbl} WHERE {ts_col} >= toDateTime('{latest_ts[:19]}') - INTERVAL 10 MINUTE LIMIT 2",
                )
            elif not ts_col:
                sample = _exec_on_ds(ds, f"SELECT * FROM {tbl} LIMIT 2")

        elif drv == "mysql":
            q_tbl = ".".join(f"`{p}`" for p in tbl.split("."))
            cols = _exec_on_ds(ds, f"DESCRIBE {q_tbl}")
            col_defs = [{"name": c[0], "type": c[1]} for c in cols[:50] if len(c) >= 2]
            sample = _exec_on_ds(ds, f"SELECT * FROM {q_tbl} LIMIT 2")
            ts_col = next((c["name"] for c in col_defs if any(t in c["type"].lower() for t in ("timestamp", "datetime"))), "")
            if ts_col:
                mx = _exec_on_ds(ds, f"SELECT MAX(`{ts_col}`) FROM {q_tbl}")
                latest_ts = mx[0][0] if mx and mx[0] else ""

        elif drv == "sqlite":
            cols = _exec_on_ds(ds, f"PRAGMA table_info({tbl})")
            col_defs = [{"name": c[1], "type": c[2]} for c in cols if len(c) >= 3]
            sample = _exec_on_ds(ds, f"SELECT * FROM {tbl} LIMIT 2")
    except Exception as exc:  # noqa: BLE001
        return ToolExecutionResult("inspect_table_schema", False, f"读取 `{tbl}` 结构失败: {type(exc).__name__}: {exc}")

    return ToolExecutionResult(
        tool_name="inspect_table_schema",
        ok=bool(col_defs),
        summary=(
            f"`{datasource}`.`{tbl}` 共 {len(col_defs)} 列（{', '.join(c['name'] for c in col_defs[:10])}）"
            + (f"，最新数据时间 `{latest_ts}`" if latest_ts else "")
        ),
        data={
            "datasource": datasource,
            "table": tbl,
            "latest_timestamp": latest_ts,
            "columns": col_defs,
            "sample_rows": [[str(x)[:90] for x in r] for r in sample[:2]],
        },
        elapsed_ms=(time.time() - t0) * 1000,
    )


def env_tool_readonly_sql_probe(datasource: str, sql: str) -> ToolExecutionResult:
    """Execute an arbitrary read-only SELECT exploration query written by the Agent on any datasource."""
    t0 = time.time()
    reg = _load_registered_datasources()
    if datasource not in reg:
        return ToolExecutionResult("run_readonly_sql_probe", False, f"未知数据源 `{datasource}`，请先调用 `discover_raw_endpoints`。")
    q_raw = (sql or "").strip().rstrip(";")
    q_nocomment = re.sub(r"(/\*.*?\*/|--[^\r\n]*)", " ", q_raw, flags=re.S).strip()
    if not q_nocomment:
        return ToolExecutionResult("run_readonly_sql_probe", False, "SQL 为空")
    if _FORBIDDEN_SQL.search(q_nocomment) or not q_nocomment.lower().startswith(("select", "show", "describe", "desc", "with")):
        return ToolExecutionResult("run_readonly_sql_probe", False, "安全护栏拦截：仅允许只读 SELECT / WITH / SHOW / DESCRIBE 查询，严禁写操作或外部表函数！")
    if ";" in q_nocomment:
        return ToolExecutionResult("run_readonly_sql_probe", False, "安全护栏拦截：禁止多语句拼接！")
    q = q_nocomment
    if q.lower().startswith(("select", "with")) and not re.search(r"\blimit\s+\d+\s*(?:format\s+\w+)?\s*$", q, re.I):
        q = re.sub(r"\s+format\s+\w+\s*$", "", q, flags=re.I)
        q = f"{q} LIMIT 25"

    ds = reg[datasource]
    try:
        if ds["driver"] == "clickhouse_http":
            utils.guard_sql(q)
        rows = _exec_on_ds(ds, q, timeout=30.0)
    except Exception as exc:  # noqa: BLE001
        return ToolExecutionResult("run_readonly_sql_probe", False, f"查询失败 ({type(exc).__name__}): {exc}")

    return ToolExecutionResult(
        tool_name="run_readonly_sql_probe",
        ok=True,
        summary=f"`{datasource}` 只读探针返回 {len(rows)} 行数据",
        data={"datasource": datasource, "sql": q, "rows": rows[:30]},
        elapsed_ms=(time.time() - t0) * 1000,
    )


def env_tool_save_mapping(
    network_name: str = "",
    note: str = "",
    discovered_roles: dict[str, Any] | None = None,
    discovered_nat_pools: list[str] | None = None,
) -> ToolExecutionResult:
    """Persist the freely discovered & operator-confirmed environment profile into data/environment_profile.json."""
    t0 = time.time()
    agent = EnvDiscoveryAgent()
    prof = agent.load_or_default()
    prof["mode"] = "agent_conversational_discovery"
    prof["discovered_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
    if network_name:
        prof["network_name"] = network_name
    if discovered_roles:
        prof.setdefault("recommended_adapters", {}).update(discovered_roles)
    if discovered_nat_pools is not None:
        prof.setdefault("topology_inference", {})["agent_discovered_nat_pools"] = discovered_nat_pools
    if note:
        prof.setdefault("operator_notes", []).append({"time": prof["discovered_at"], "note": note})
    utils.ensure_dir(agent.profile_path.parent)
    agent.profile_path.write_text(json.dumps(prof, ensure_ascii=False, indent=2), encoding="utf-8")
    return ToolExecutionResult(
        tool_name="save_environment_mapping",
        ok=True,
        summary=f"已将探索确认的环境拓扑与表映射持久化至 `{agent.profile_path.name}`。",
        data={"saved_path": str(agent.profile_path), "recommended_adapters": prof.get("recommended_adapters")},
        elapsed_ms=(time.time() - t0) * 1000,
    )


# 100% Zero-Prior Tool Schemas: NO mention of server count, specific DB vendors, or USTC table names!
ENV_EXPLORATION_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "discover_raw_endpoints",
            "description": "零先验环境探针第一步：扫描当前环境变量、本地文件或已注册连接中是否存在可达的原始数据端点（不预设服务器数量、数据库类型或业务用途）。若为空，应向用户询问连接方式。",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "register_datasource",
            "description": "动态接入一个新的数据库端点（如用户在对话中提供的 ClickHouse、MySQL/MariaDB 或 SQLite 地址与凭据），验证连通性并分配数据源别名。",
            "parameters": {
                "type": "object",
                "properties": {
                    "alias": {"type": "string", "description": "自定义数据源别名，如 ds_core_1"},
                    "driver": {"type": "string", "description": "clickhouse_http | mysql | sqlite"},
                    "endpoint": {"type": "string", "description": "如 http://127.0.0.1:8123 或 127.0.0.1:3306 或文件路径"},
                    "user": {"type": "string"},
                    "password": {"type": "string"},
                    "database": {"type": "string"},
                },
                "required": ["alias", "driver", "endpoint"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_databases_and_tables",
            "description": "枚举任意已连接数据源（或全部可达端点）中的数据库、表名、存储引擎与记录规模，用于自由探索陌生环境的数据资产。",
            "parameters": {
                "type": "object",
                "properties": {
                    "datasource": {"type": "string", "description": "数据源别名（由 discover_raw_endpoints 返回），默认 all"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "inspect_table_schema",
            "description": "读取指定数据源中某张表的字段定义、自动探测最新数据时间戳并抽取少量样本行，供智能体自主推断字段语义与采集时效。",
            "parameters": {
                "type": "object",
                "properties": {
                    "datasource": {"type": "string", "description": "数据源别名"},
                    "table": {"type": "string", "description": "库表名（如 db.table 或 table）"},
                },
                "required": ["datasource", "table"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_readonly_sql_probe",
            "description": "在指定数据源上执行只读 SELECT/WITH 统计探针（自动拦截任何写操作并限制返回行数），用于自主验证地址分布、计算 NAT 扇入基数熵或关联测试。",
            "parameters": {
                "type": "object",
                "properties": {
                    "datasource": {"type": "string", "description": "数据源别名"},
                    "sql": {"type": "string", "description": "只读 SELECT 查询语句（对大表须带窄时间窗口过滤）"},
                },
                "required": ["datasource", "sql"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "save_environment_mapping",
            "description": "在完成自由探索并与用户对话确认后，将推断出的表角色映射、关键字段与共享 NAT 地址池写入 data/environment_profile.json。",
            "parameters": {
                "type": "object",
                "properties": {
                    "network_name": {"type": "string"},
                    "note": {"type": "string"},
                    "discovered_roles": {"type": "object", "description": "推断出的各类数据源表/字段映射"},
                    "discovered_nat_pools": {"type": "array", "items": {"type": "string"}},
                },
            },
        },
    },
]

ALL_AGENT_TOOL_SCHEMAS: list[dict[str, Any]] = ENV_EXPLORATION_SCHEMAS + OPENAI_TOOL_SCHEMAS

ENV_TOOL_DISPATCH = {
    "discover_raw_endpoints": env_tool_discover_endpoints,
    "register_datasource": env_tool_register_datasource,
    "list_databases_and_tables": env_tool_list_tables,
    "inspect_table_schema": env_tool_inspect_schema,
    "run_readonly_sql_probe": env_tool_readonly_sql_probe,
    "save_environment_mapping": env_tool_save_mapping,
}


def dispatch_any_agent_tool(name: str, args: dict[str, Any]) -> ToolExecutionResult:
    if name in ENV_TOOL_DISPATCH:
        try:
            return ENV_TOOL_DISPATCH[name](**args)
        except Exception as exc:  # noqa: BLE001
            return ToolExecutionResult(name, False, f"探针异常 ({type(exc).__name__}): {exc}")
    return execute_tool(name, args)


CONVERSATIONAL_ROUTER_SYSTEM = """你是「网络攻击溯源与零先验环境自适应智能体（Autonomous Network Provenance Agent）」。

核心原则：
1. 【零先验自由探索（Zero-Prior Exploration）】：面对一个新环境时，你绝不预设目标网络有几台服务器、使用什么数据库引擎、叫什么表名或有哪些网段。你先通过 `discover_raw_endpoints` 检查是否有可达端点（或主动询问管理员提供数据库连接/日志路径并调用 `register_datasource`），再自主调用 `list_databases_and_tables`、`inspect_table_schema`、`run_readonly_sql_probe` 观察真实表结构、采样数据与并发扇入熵，边探索边与管理员对话求证，最终生成 `environment_profile.json`。
2. 【宁可未归属，绝不指错人（Fail-Closed）】：在共享 NAT 出口上必须依据五元组时空窗口收敛，严禁把网关设备端口当作终端位置，严禁输出未经工具回执证实的实名账号或 MAC。
"""


def run_multi_turn_llm_chat(
    history: list[dict[str, Any]],
    user_message: str,
    llm_cfg: dict[str, str],
) -> tuple[str, list[dict[str, Any]]] | None:
    """Execute genuine multi-turn conversational ReAct loop when LLM API (or local Ollama) is configured."""
    api_key = (llm_cfg.get("api_key") or "").strip()
    if not api_key:
        return None

    try:
        from openai import OpenAI

        client = OpenAI(
            api_key=api_key,
            base_url=llm_cfg.get("base_url") or config.LLM_BASE_URL,
            timeout=float(config.LLM_TIMEOUT),
            max_retries=2,
        )
        messages: list[dict[str, Any]] = [{"role": "system", "content": CONVERSATIONAL_ROUTER_SYSTEM}]
        for h in history[-10:]:
            role = "user" if h.get("role") == "human" else "assistant"
            if h.get("content"):
                messages.append({"role": role, "content": str(h["content"])[:3000]})
        messages.append({"role": "user", "content": user_message})

        tool_logs: list[dict[str, Any]] = []
        for _step in range(8):
            resp = client.chat.completions.create(
                model=llm_cfg.get("model") or config.LLM_MODEL,
                messages=messages,
                tools=ALL_AGENT_TOOL_SCHEMAS,
                tool_choice="auto",
                temperature=0.25,
            )
            msg = resp.choices[0].message
            t_calls = getattr(msg, "tool_calls", None) or []
            if not t_calls:
                return (msg.content or ""), tool_logs

            messages.append(msg.model_dump(exclude_none=True))
            for tc in t_calls:
                fn_name = tc.function.name
                try:
                    fn_args = json.loads(tc.function.arguments or "{}")
                except ValueError:
                    fn_args = {}
                res = dispatch_any_agent_tool(fn_name, fn_args)
                tool_logs.append({
                    "tool": fn_name,
                    "args": fn_args,
                    "summary": res.summary,
                    "elapsed_ms": round(res.elapsed_ms, 1),
                })
                messages.append({
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "content": json.dumps({"summary": res.summary, "data": res.data}, ensure_ascii=False)[:6000],
                })

        final_resp = client.chat.completions.create(
            model=llm_cfg.get("model") or config.LLM_MODEL,
            messages=messages + [{"role": "user", "content": "请汇总工具探索结果，直接回复用户。"}],
            temperature=0.25,
        )
        return (final_resp.choices[0].message.content or ""), tool_logs
    except Exception:  # noqa: BLE001
        return None
