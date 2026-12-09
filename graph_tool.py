"""生图工具：把溯源图做成可以被任何程序调用的命令行接口。

三种用法：

  1. 从图规格渲染（大模型、人工手写都能用）
       python graph_tool.py --spec graph.json --report behavior_report/x.md
  2. 校验一份规格，不落盘
       python graph_tool.py --check graph.json
  3. 从已有报告的 sidecar 证据重建确定性图
       python graph_tool.py --from-report behavior_report/x.md

出向图依赖端口映射数与会话数，重建必须重跑 analyze_outbound，本工具会直接拒绝，
而不是画一张缺数字的图——宁可不出，也不出错图。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import graph
import utils


def _load(path: str) -> Any:
    # utf-8-sig：Windows 记事本 / PowerShell 存出来的 JSON 常带 BOM，
    # 用 utf-8 读会直接 JSONDecodeError，这里替使用者吃掉。
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def cmd_check(args: argparse.Namespace) -> int:
    spec = _load(args.check)
    try:
        model = graph.from_spec(spec)
    except graph.SpecError as exc:
        print(f"[×] 规格不合法：{exc}")
        return 1
    layers: dict[int, int] = {}
    for node in model.nodes:
        layers[node.layer] = layers.get(node.layer, 0) + 1
    shape = " / ".join(f"L{k}:{v}" for k, v in sorted(layers.items()))
    print(f"[√] 规格合法：{len(model.nodes)} 节点、{len(model.edges)} 连线（{shape}）")
    return 0


def cmd_spec(args: argparse.Namespace) -> int:
    spec = _load(args.spec)
    try:
        model = graph.from_spec(spec)
    except graph.SpecError as exc:
        print(f"[×] 规格不合法：{exc}")
        return 1
    report = Path(args.report or "graph.md")
    if not args.force:
        # 报告旁边的同名 PNG 是确定性证据图，不能被一次手工渲染悄悄顶掉。
        # 要覆盖必须显式 --force：这是"宁可不出，也不出错图"在工具层的落实。
        clash = report.with_name(report.stem + ".png")
        if clash.exists():
            print(f"[×] 已存在同名图：{clash.name}")
            print("    那张是报告的证据图（确定性生成）。换一个 --report 路径，")
            print("    或确认要覆盖后加 --force。")
            return 1
    try:
        art = graph.save(model, report)
    except OSError as exc:
        print(f"[×] 写图失败：{exc}")
        return 1
    print(f"[√] 图: {art['png']}")
    print(f"    Mermaid 源码: {art['mmd']}")
    print(f"    规模: {len(model.nodes)} 节点 / {len(model.edges)} 连线")
    return 0


def cmd_from_report(args: argparse.Namespace) -> int:
    report = Path(args.from_report)
    if not report.is_file():
        print(f"[×] 报告不存在：{report}")
        return 1
    side = Path(str(report) + ".json")
    if not side.is_file():
        print(f"[×] 缺少证据文件：{side.name}")
        return 1
    evidence = json.loads(side.read_text(encoding="utf-8"))
    kind = evidence.get("kind", "")
    window = " ~ ".join(evidence.get("window") or []) or evidence.get("alert_time", "")

    if kind == "inbound":
        model = graph.build_inbound(
            evidence.get("attacker", ""),
            evidence.get("subject", ""),
            evidence.get("victim_identity"),
            distinct_attackers=int(evidence.get("distinct_attackers") or 1),
            spread_targets=int(evidence.get("spread_targets") or 1),
            window=window,
            confidence=evidence.get("confidence") or "-",
        )
    elif kind in ("unresolved", "device_only", "exhausted"):
        model = graph.build_unresolved(
            evidence.get("subject", ""), peers=None,
            dests=int(evidence.get("dests") or 0), kinds=int(evidence.get("kinds") or 0),
            window=evidence.get("alert_time", ""),
            carrier=evidence.get("is_nat_carrier"),  # None = 未判定，不能当成"非出口"
        )
    elif kind == "outbound":
        print("[×] 出向图依赖端口映射数、会话数与活跃时段，证据文件里没有这些明细。")
        print("    请重跑：python analyze_outbound.py <账号> <时间> --out <同一路径>")
        return 1
    else:
        print(f"[×] 不支持的报告类型：{kind!r}")
        return 1

    art = graph.save(model, report)
    print(f"[√] 图: {art['png']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="溯源图生图工具")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--spec", help="图规格 JSON，渲染输出")
    group.add_argument("--check", help="只校验图规格")
    group.add_argument("--from-report", help="从报告的 sidecar 证据重建图")
    parser.add_argument("--report", help="图片输出用的报告路径（决定同名 .png/.mmd 位置）")
    parser.add_argument("--force", action="store_true",
                        help="允许覆盖已存在的同名 .png（默认拒绝，避免顶掉报告的证据图）")
    args = parser.parse_args(argv)

    if args.check:
        return cmd_check(args)
    if args.spec:
        return cmd_spec(args)
    return cmd_from_report(args)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())