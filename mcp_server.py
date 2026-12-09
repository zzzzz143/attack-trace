# -*- coding: utf-8 -*-
"""Standard Model Context Protocol (MCP) Server for Campus CGNAT Attack Attribution (`mcp_server.py`).

Allows binding the entire CGNAT Attribution & Autonomous Environment-Discovery system directly
into ANY conversational AI agent host (Antigravity, Claude Code, Cursor, Cherry Studio, Dify,
Cline, OpenClaw, etc.) via standard JSON-RPC 2.0 over `stdio`—requiring ZERO extra API keys
(it reuses the host conversational agent's own LLM!).

Example `mcp_config.json` snippet to mount into any MCP client:
{
  "mcpServers": {
    "cgnat-provenance-agent": {
      "command": "python",
      "args": ["-u", "d:/MoveToD/Desktop/攻击溯源/mcp_server.py"]
    }
  }
}

Self-test:
    python mcp_server.py --self-test
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from super_agent.env_chat_agent import ALL_AGENT_TOOL_SCHEMAS, dispatch_any_agent_tool

SERVER_INFO = {
    "name": "cgnat-provenance-super-agent",
    "version": "2.0.0",
}
PROTOCOL_VERSION = "2024-11-05"


def _mcp_tools_list() -> list[dict[str, Any]]:
    out = []
    for item in ALL_AGENT_TOOL_SCHEMAS:
        fn = item.get("function") or {}
        out.append({
            "name": fn.get("name"),
            "description": fn.get("description", ""),
            "inputSchema": fn.get("parameters") or {"type": "object", "properties": {}},
        })
    return out


def handle_jsonrpc(req: dict[str, Any]) -> dict[str, Any] | None:
    method = req.get("method", "")
    req_id = req.get("id")
    params = req.get("params") or {}

    # JSON-RPC 2.0 Notifications omit the `id` member entirely and expect no response
    if "id" not in req:
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": SERVER_INFO,
                "instructions": (
                    "零先验网络攻击溯源与环境自适应探索 MCP 服务。"
                    "接入未知环境时绝不预设服务器数量、数据库类型或表名，先调 discover_raw_endpoints / register_datasource / "
                    "list_databases_and_tables / inspect_table_schema / run_readonly_sql_probe 自由探索并与用户对话确认；"
                    "对具体攻击事件溯源时先调 classify_ip_role 区分多租户共享 NAT 出口与单机资产，严守 Fail-Closed 零猜测原则。"
                ),
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": _mcp_tools_list()}}

    if method == "tools/call":
        t_name = str(params.get("name") or "")
        t_args = params.get("arguments") or {}
        res = dispatch_any_agent_tool(t_name, t_args)
        payload = {
            "ok": res.ok,
            "summary": res.summary,
            "proved_ips": res.proved_ips,
            "proved_accounts": res.proved_accounts,
            "proved_macs": res.proved_macs,
            "proved_ports": res.proved_ports,
            "elapsed_ms": round(res.elapsed_ms, 1),
            "data": res.data,
        }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
                "isError": not res.ok,
            },
        }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def run_stdio_server() -> int:
    import contextlib

    sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    proto_out = sys.stdout
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except ValueError:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
            proto_out.write(json.dumps(err, ensure_ascii=False) + "\n")
            proto_out.flush()
            continue
        # Redirect any stray print() inside downstream tools to stderr so stdio JSON-RPC frames stay clean!
        with contextlib.redirect_stdout(sys.stderr):
            if isinstance(req, list):
                batch_res = [r for item in req if isinstance(item, dict) and (r := handle_jsonrpc(item)) is not None]
                resp: Any = batch_res if batch_res else None
            elif isinstance(req, dict):
                resp = handle_jsonrpc(req)
            else:
                resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
        if resp is not None:
            proto_out.write(json.dumps(resp, ensure_ascii=False) + "\n")
            proto_out.flush()
    return 0


def run_selftest() -> int:
    r_init = handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert r_init and r_init["result"]["serverInfo"]["name"] == "cgnat-provenance-super-agent"

    r_list = handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    tools = r_list["result"]["tools"]
    names = {t["name"] for t in tools}
    for expected in (
        "discover_raw_endpoints",
        "register_datasource",
        "list_databases_and_tables",
        "inspect_table_schema",
        "run_readonly_sql_probe",
        "classify_ip_role",
        "trace_nat_session",
        "probe_bras_session",
        "probe_wireless_ac_client",
        "correlate_entity_kill_chain",
    ):
        assert expected in names, f"Missing MCP tool: {expected}"

    r_ep = handle_jsonrpc({
        "jsonrpc": "2.0",
        "id": 25,
        "method": "tools/call",
        "params": {"name": "discover_raw_endpoints", "arguments": {}},
    })
    assert r_ep and r_ep["result"]["isError"] is False
    ep_data = json.loads(r_ep["result"]["content"][0]["text"])["data"]
    sample_ds = (ep_data.get("endpoints") or [{}])[0].get("alias", "local_sqlite_state")

    r_call = handle_jsonrpc({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "classify_ip_role", "arguments": {"ip": "210.45.118.12"}},
    })
    assert r_call and r_call["result"]["isError"] is False
    parsed = json.loads(r_call["result"]["content"][0]["text"])
    assert parsed["data"]["is_shared_nat"] is True

    # Verify SQL guardrail blocks write statements in run_readonly_sql_probe!
    r_guard = handle_jsonrpc({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {"name": "run_readonly_sql_probe", "arguments": {"datasource": sample_ds, "sql": "DROP TABLE any_table"}},
    })
    assert r_guard and r_guard["result"]["isError"] is True
    print(f"[√] MCP Server 自测通过：共暴露 {len(tools)} 个零先验探索与溯源工具，只读护栏生效。")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="CGNAT Attack Attribution MCP Server (stdio)")
    ap.add_argument("--self-test", action="store_true", help="验证 MCP 协议握手、工具清单与安全护栏")
    args = ap.parse_args(argv)
    if args.self_test:
        return run_selftest()
    return run_stdio_server()


if __name__ == "__main__":
    raise SystemExit(main())
