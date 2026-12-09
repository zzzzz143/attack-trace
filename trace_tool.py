"""单点溯源工具：给一个 IP（可选端口和时间），输出「公网出口 → CGNAT → 账号 → 接入位置」的完整链路。

与主控的关系：
  * 主控（main_orchestrator）负责批量调度和落库；
  * 本工具负责临时、单次的人工核查——拿到一个可疑 IP 立刻定位到人。

用法：
    python trace_tool.py 222.195.81.49 --port 9993 --time "2026-10-27 23:59:59"
    python trace_tool.py 100.64.189.209 --time "2026-10-27 23:59:59"
    python trace_tool.py 114.214.224.182 --out _tmp/trace.md
"""

from __future__ import annotations

import argparse
import ipaddress
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import config
import utils
from utils import Md, fmt, parse_ts


def _layer(ip: str) -> str:
    """地址层级。NAT 出口和访客池单列，因为它们和"校园公网主机"的处置方式完全不同。"""
    if utils.is_nat_egress(ip):
        return "NAT出口"
    if utils.is_guest_nat(ip):
        return "访客出口"
    if utils.is_cgnat(ip):
        return "CGNAT"
    if utils.is_campus_public(ip):
        return "校园公网"
    addr = utils.parse_addr(ip)
    if addr is None:
        return "非法地址"
    if addr.is_private:
        return "内网私有"
    if addr.is_loopback or addr.is_multicast or addr.is_reserved:
        return "特殊地址"
    return "校外公网"


def trace(
    subject_ip: str,
    port: int | None = None,
    at: Any = None,
    window_hours: float | None = None,
    dest_ip: str | None = None,
) -> dict[str, Any]:
    """执行一次溯源，返回结构化结果（不渲染）。"""
    window_hours = window_hours if window_hours is not None else config.WINDOW_HOURS
    at = parse_ts(at) if at else datetime.now()
    t0, t1 = at - timedelta(hours=window_hours), at + timedelta(hours=window_hours)
    t0s, t1s = fmt(t0), fmt(t1)

    result: dict[str, Any] = {
        "subject_ip": subject_ip,
        "port": port,
        "alert_time": fmt(at),
        "window": [t0s, t1s],
        "layer": _layer(subject_ip),
        "chain": [],
        "nat_candidates": [],
        "identity": None,
        "confidence": "none",
        "sharing": 0,
        "notes": [],
    }

    chain: list[str] = result["chain"]
    chain.append(f"起点：`{subject_ip}`（{result['layer']}）")

    # ---- 1. 统一走 resolve_identity：先试直连，失败再反向 NAT ----
    if result["layer"] == "校外公网":
        chain.append("目标在校外，本环境没有其身份数据；仅能提供告警与流量侧画像。")
        result["notes"].append("如需研判校外攻击源，请使用 analyze_inbound.py。")
    else:
        if result["layer"] in ("校园公网", "NAT出口"):
            result["sharing"] = utils.nat_sharing(subject_ip, t0, t1)
        if result["layer"] == "NAT出口":
            result["notes"].append(
                "该地址是 NAT 出口池成员，背后通常有几十个终端共用同一个 IP；"
                "只凭 IP 定位会串号，必须带 --port 反查端口映射。"
            )
        if result["layer"] == "访客出口":
            result["notes"].append(
                "该地址是访客无线共用地址（第 7 类）：固定公网 IP，背后几十台设备均不认证，"
                "认证库没有账号。只能按 MAC 定位，按 IP 无法指人。"
            )

        ident = utils.resolve_identity(subject_ip, port, t0, t1, at=fmt(at), dest_ip=dest_ip)
        result["identity"] = ident.get("identity")
        result["confidence"] = ident.get("confidence", "none")
        result["nat_candidates"] = ident.get("candidates") or []
        for step in ident.get("chain", []):
            chain.append(step)

        if ident.get("cgnat_ip"):
            subject_ip = ident["cgnat_ip"]
            result["layer"] = "CGNAT"

        if result["identity"] and result["identity"].get("username"):
            info = result["identity"]
            chain.append(
                f"命中账号：`{info.get('username')}`"
                + (f"，MAC `{info.get('mac')}`" if info.get("mac") else "")
            )
            if info.get("mac_source") and info["mac_source"] != "auth":
                result["notes"].append(
                    f"MAC 来源为 `{info['mac_source']}`，非认证库直采，可能是交换机转发口 MAC，"
                    "不能直接当作终端网卡地址。"
                )
            if not info.get("direct"):
                result["notes"].append(
                    "认证库只给出汇聚/核心交换机的转发口，说明该地址不是终端直连地址；"
                    "能定位到「谁在用」，但定位不到「插在哪个墙面端口」。"
                )

        campus_layer = result["layer"] in ("校园公网", "NAT出口")
        if campus_layer and not port and result["confidence"] == "none":
            result["notes"].append(
                "目标是校园公网/NAT 出口地址，直连未命中且没有提供端口，无法反查 CGNAT 映射；"
                "请补充 --port（取告警中的源端口，通常是 nat_port）。"
            )
        elif campus_layer and result["confidence"] == "none":
            result["notes"].append(
                f"`{subject_ip}:{port}` 在窗口内没有 NAT 映射记录。可能是端口已被回收、"
                "记录未落库，或该地址并非本环境 CGNAT 出口。"
            )
        if len(result["nat_candidates"]) > 1:
            result["notes"].append(
                f"同一端口在窗口内出现 {len(result['nat_candidates'])} 个不同的 CGNAT 映射，"
                "已按与告警时刻的时间接近度排序，其余候选见下表。"
            )

    if result["sharing"] and result["sharing"] > 1:
        result["notes"].append(
            f"该公网出口在窗口内被 {result['sharing']} 个 CGNAT 用户共用，"
            "仅凭 IP 定位会串号，必须带端口。"
        )

    # ---- 2. 账号查不到且非共享 NAT 出口时，转去设备库（交换机 ARP/MAC 表）继续追物理位置 ----
    # 注意：多租户共享 NAT 出口严禁查交换机端口（否则只会追到核心 NAT 路由器接口而非真实终端）！
    result["device"] = None
    if result["layer"] in ("校园公网", "CGNAT", "内网私有") and not utils.is_shared_nat(subject_ip, fmt(at)):
        device = utils.device_trace(subject_ip, t0, t1)
        result["device"] = device
        if device.get("mac"):
            v_disp = utils.format_vlan(device.get("vlan"), device.get("vlan_name") or "") or "未知"
            chain.append(
                f"设备库：MAC `{device['mac']}`"
                + (f"（{device['vm_vendor']}）" if device.get("vm_vendor") else "")
                + f"，ARP 出现在 `{device['arp_on']}`，VLAN {v_disp}"
            )
            if device.get("verdict") == "direct" and device.get("access"):
                acc = device["access"]
                chain.append(f"接入口：`{acc['device']}` {acc['port']}（该端口仅 {acc['macs']} 个 MAC）")
            elif device.get("verdict") == "hypervisor" and device.get("access"):
                acc = device["access"]
                chain.append(f"虚拟化宿主机口：`{acc['device']}` {acc['port']}（{device.get('vm_vendor')}，承载 {acc['macs']} 个 MAC）")
            elif device.get("verdict") == "wireless_ap" and device.get("wireless"):
                chain.append(f"无线接入点：AP `{device['wireless'].get('ap_display')}`")
            elif device.get("verdict") == "trunk":
                if device.get("note"):
                    result["notes"].append(device["note"])
                result["notes"].append(
                    "该 MAC 出现在多个挂着较多 MAC 的上联口上，MAC 表无法定位到具体单机物理口；"
                    "需要结合虚拟化平台或机房台账确认。"
                )
        elif device.get("verdict") == "routed" and device.get("route"):
            rt = device["route"]
            chain.append(
                f"三层路由边界：`{rt['router']}` 命中 `{rt['matched_cidr']}` → 下一跳 `{rt.get('next_hop') or '直连'}`"
                + (f"（出接口 `{rt['next_hop_port']}`）" if rt.get("next_hop_port") else "")
            )
            if device.get("note"):
                result["notes"].append(device["note"])
        elif device.get("error"):
            result["notes"].append(f"设备库未命中：{device['error']}")

    result["resolved_ip"] = subject_ip
    return result


def render_md(result: dict[str, Any]) -> str:
    md = Md(f"单点溯源: `{result['subject_ip']}`")
    md.p(f"- **基准时间**: `{result['alert_time']}`（窗口 ±{config.WINDOW_HOURS:g} 小时）")
    md.p(f"- **分析窗口**: `{result['window'][0]}` ~ `{result['window'][1]}`")

    md.section("溯源链路")
    md.code("\n".join(f"{i + 1}. {s}" for i, s in enumerate(result["chain"])))

    md.section("定位结果")
    ident = result.get("identity") or {}
    mac_text = "未查到"
    if ident.get("mac"):
        mac_text = f"`{ident['mac']}`"
        if ident.get("mac_from_switch"):
            mac_text += "（交换机侧端口 MAC，非终端网卡）"
    md.table(
        ["维度", "结果"],
        [
            ("最终地址", f"`{result.get('resolved_ip')}`（{result['layer']}）"),
            ("账号", f"`{ident.get('username')}`" if ident.get("username") else "未找到"),
            ("MAC", mac_text),
            ("接入位置", f"`{ident.get('location')}`" if ident.get("location") else "未查到"),
            ("可信度", result.get("confidence", "none")),
            ("同出口共享用户", result.get("sharing", 0)),
        ],
    )

    if result.get("nat_candidates"):
        md.section("NAT 候选映射")
        md.table(
            ["CGNAT 地址", "源端口", "NAT 端口", "首次", "末次", "会话数"],
            [
                (f"`{m['cgnat_ip']}`", m["src_port"], m["nat_port"], m["first"], m["last"], m["flows"])
                for m in result["nat_candidates"][:10]
            ],
        )

    dev = result.get("device") or {}
    if dev.get("mac"):
        md.section("设备侧定位（交换机 ARP / MAC 表）")
        v_disp = utils.format_vlan(dev.get("vlan"), dev.get("vlan_name") or "") or "未查到"
        rows_dev = [
            ("MAC", f"`{dev['mac']}`" + (f"（{dev['vm_vendor']} 虚拟网卡 OUI）" if dev.get("vm_vendor") else "")),
            ("ARP 所在设备", f"`{dev['arp_on']}`"),
            ("VLAN", v_disp),
            ("定位结论", dev.get("location") or "未定"),
            ("可信度", dev.get("confidence") or "未知"),
            ("判定", dev.get("note") or "未判定"),
        ]
        if dev.get("wireless") and dev["wireless"].get("ap_display"):
            rows_dev.append(("无线控制器定位", f"AP `{dev['wireless']['ap_display']}`"))
        if dev.get("ipv6"):
            rows_dev.append(("双栈 IPv6 佐证", "、".join(f"`{x['ipv6']}`" for x in dev["ipv6"][:3])))
        if dev.get("access"):
            acc = dev["access"]
            v_tag = dev.get("verdict")
            label = (
                "最可能的接入口" if v_tag == "direct"
                else ("虚拟化宿主机物理口" if v_tag == "hypervisor" else "最接近的上联口")
            )
            rows_dev.insert(3, (label, f"`{acc['device']}` {acc['port']}"))
        md.table(["维度", "结果"], rows_dev)
        hops = dev.get("descend") or []
        if hops:
            md.p(f"- **逐跳下钻轨迹**（自 `{dev.get('descend_start', '')}` 起）：")
            md.table(
                ["层", "设备 / 端口", "同口 MAC 数", "对端依据", "结论"],
                [
                    (
                        str(idx_h),
                        f"`{h['device']}` / {h['port']}" + (f"（成员 `{h['member_port']}`）" if h.get("member_port") else ""),
                        str(h["macs"]) if h.get("macs") is not None else "查询失败",
                        (h.get("desc") or "—") + ("（LLDP）" if h.get("peer_src") == "lldp" else ""),
                        h.get("note") or h.get("verdict") or "",
                    )
                    for idx_h, h in enumerate(hops, 1)
                ],
            )
        cands = [c for c in dev.get("candidates") or [] if c.get("macs", -1) >= 0][:8]
        if cands:
            md.table(
                ["候选交换机", "端口", "端口上 MAC 数", "角色"],
                [(f"`{c['device']}`", c["port"], c["macs"], c["role"]) for c in cands],
            )
            md.p("- 端口上 MAC 数接近 1 说明是直连终端；几百上千说明是上联口或虚拟化宿主机 trunk 口。")
        clues = utils.identity_by_mac(dev["mac"])
        if clues and not ident.get("username"):
            md.p("- **曾关联该 MAC 的历史账号/台账线索**（仅作排查参考，非当刻实名认定）：")
            md.table(
                ["账号", "关联地址/来源", "起始时间", "最后更新"],
                [(o["username"], o["ip"], o["start"], o["last"]) for o in clues[:5]],
            )
    elif dev.get("verdict") == "routed" and dev.get("route"):
        rt = dev["route"]
        md.section("设备侧定位（三层路由边界）")
        v_disp = utils.format_vlan(rt.get("vlan"), rt.get("vlan_name") or "")
        rows_rt = [
            ("核心路由设备", f"`{rt['router']}`"),
            ("最长匹配网段", f"`{rt['matched_cidr']}`（协议 `{rt.get('protocol') or '未知'}`）"),
            ("出接口 / VLAN", f"`{rt.get('interface') or '—'}`" + (f" / VLAN {v_disp}" if v_disp else "")),
            ("下一跳网关", f"`{rt.get('next_hop') or '直连'}`"
                           + (f"（端口 `{rt['next_hop_port']}`）" if rt.get("next_hop_port") else "")),
        ]
        if rt.get("next_hop_desc"):
            rows_rt.append(("下一跳链路描述", f"`{rt['next_hop_desc']}`"))
        if rt.get("next_hop") and rt.get("next_hop") != "0.0.0.0":
            rows_rt.append(("下一跳纳管状态", utils.ledger_clause(rt.get("next_hop_ledger"))))
        md.table(["维度", "结果"], rows_rt)

    if result.get("notes"):
        md.section("注意事项")
        md.bullets(result["notes"])

    errors = utils.take_errors()
    if errors:
        md.section("数据源异常与证据缺口")
        md.table(["类型", "上下文", "错误"], [(e["kind"], e["context"][:60], e["detail"][:120]) for e in errors])
    return md.text()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="单点溯源：IP → 账号 → 位置")
    parser.add_argument("ip", help="要溯源的 IP")
    parser.add_argument("--port", type=int, help="告警中的端口（公网侧溯源必填）")
    parser.add_argument("--dst-ip", dest="dst_ip", help="告警中的目的 IP（用于共享出口五元组收敛）")
    parser.add_argument("--time", help="告警时间，默认当前时间")
    parser.add_argument("--window", type=float, default=config.WINDOW_HOURS, help="时间窗半径（小时）")
    parser.add_argument("--out", help="Markdown 输出路径；不给则打印到标准输出")
    args = parser.parse_args(argv)

    try:
        args.ip = utils.check_ip(args.ip)
    except ValueError as exc:
        print(f"[!] {exc}")
        return 1

    result = trace(args.ip, args.port, args.time, args.window, dest_ip=args.dst_ip)
    text = render_md(result)

    if args.out:
        path = Path(args.out)
        utils.save_report(path, text)
        utils.save_evidence(path, {k: v for k, v in result.items() if k != "identity"} | {
            "identity": result.get("identity"),
            "kind": "trace",
        })
        print(f"[√] 报告: {path}")
        ident = result.get("identity") or {}
        print(f"    {result['layer']} → 账号 {ident.get('username') or '未找到'} "
              f"| 位置 {ident.get('location') or '-'} | 可信度 {result['confidence']}")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())