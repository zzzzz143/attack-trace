"""LLM 智能研判。

与旧版的区别：
  * 预审不再用正则猜中文措辞，而是读分析脚本落下的结构化证据（*.md.json）；
  * 入向/出向使用不同 prompt，分别侧重对外封堵与内部失陷排查；
  * 报告过长时按章节边界截断，并在 prompt 里明确告知模型「内容被截断」，
    避免模型把缺失当成「没有」；
  * 结果按内容哈希缓存，重跑/调参不重复计费；已有 FINAL_REPORT 直接跳过。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any

import config
import graph
import utils

CACHE_DIRNAME = ".cache"

# 两类报告共用的硬约束
COMMON_RULES = """
硬性要求：
1. 只能基于报告与结构化证据中出现的**具体数据**下结论，禁止脑补未提供的字段（如进程名、账号密码、终端型号）。
2. 必须严格遵循报告标注的归属置信度：「精确归属·直连认证」与「精确归属·NAT五元组核验」均已完成当刻在线会话与五元组闭环核验，可直接针对该主体给出排查动作；被标为「推估」或「未归属」的内容只能作线索，不能直接指认个人。
3. `Permit & Logging` 表示旁路检测未拦截，不等于「无害」；`Drop & Logging` 表示已拦截，
   也不等于「攻击失败」。两者都要在结论中如实说明。
4. 若关键数据源查询失败或缺席，必须在报告中明确指出「证据缺口」，不得用「未发现」代替「未查到」。
5. 输出使用中文 Markdown，结构清晰，不要逐行复述原始表格。
"""

# 图一律由 analyze_* 从结构化证据确定性生成，模型不参与画图。
# 这个规则默认关闭（config.GRAPH_FROM_LLM=False）：打开也只是让模型多给一份
# 规格留档，_apply_graph_spec 不会拿它覆盖那张确定性 PNG。
GRAPH_RULE = """
6. 报告正文之后，附一个「溯源图规格」代码块，仅用于留档比对：
   - 只允许使用报告与证据里**实际出现**的 IP、账号、端口，一个都不许编；
   - 画的是链路结构：左边身份、右边行为，layer 从 0 开始逐层递增；
   - 每个节点的 sub 写该段的**证据**（端口数、会话数、活跃时段、位置），不写形容词；
   - 若这份材料不足以画出有意义的链路（例如只有单条无扩散的记录），就不输出该代码块。
""" if config.GRAPH_FROM_LLM else ""

INBOUND_SYSTEM = f"""
你是一名校园网安全运营中心（SOC）的应急响应专家，负责**入向攻击**研判。
你的读者是负责边界防护与资产加固的运维人员，因此报告要能直接指导「封谁、护谁、怎么护」。

报告结构：
1. **事件定性**：这是针对性攻击、广撒网扫描、误报，还是正常业务（如虚拟组网工具、CDN、扫描器）。
2. **攻击面分析**：攻击者是谁、打了哪些端口/服务、是否命中已知漏洞、设备是否已拦截。
3. **受害资产风险**：结合账号归属与接入位置，判断该资产承载的业务与暴露程度。
4. **处置建议**：给出可执行的封禁清单（IP/CIDR、端口）、资产侧加固动作、以及需要进一步人工确认的点。

特别注意：本环境的 `Proxy_Tool_ZeroTier/FRP/NPS` 类告警日均百万级，多为用户自装工具，
单条告警不足以定性为攻击；请结合方向、端口、重复次数与资产归属判断，不要一律拔高。
{GRAPH_RULE}
{COMMON_RULES}
"""

OUTBOUND_SYSTEM = f"""
你是一名校园网安全运营中心（SOC）的应急响应专家，负责**出向异常**研判。
你的读者是负责终端处置与内网排查的运维人员，因此报告要能直接指导「查哪台、查什么、怎么清」。

报告结构：
1. **事件定性**：内部失陷（木马/远控/挖矿/代理穿透）、违规使用（P2P/翻墙/私搭服务），还是误报。
2. **外联行为还原**：账号 → 接入位置 → NAT 出口 → 外联目的地，串成可追溯的链路；
   重点解释异常端口、异常国家/地区、大流量外发、长连接心跳等特征。
3. **威胁线索分级**：把证据分成「可直接定性」「需进一步验证」「仅为背景」三档。
4. **处置建议**：终端侧排查清单（进程、服务、启动项、代理配置、计划任务）、
   网络侧封禁建议、以及需要向用户核实的具体问题。

特别注意：
- 基础报告中的外联会话与告警明细已按该账号在窗口内的实际持有时段与五元组精确过滤，凡标注「推估」的内容不得作为定性依据。
- 报告中的「DNS 与域名访问取证」融合了本人持有时段内的实时 DPI 域名流，若出现矿池/远控异常域名应结合外联端口交叉研判。
{GRAPH_RULE}
{COMMON_RULES}
"""


# --------------------------------------------------------------------------
# 预审
# --------------------------------------------------------------------------
def load_evidence(report_path: Path) -> dict[str, Any]:
    side = Path(str(report_path) + ".json")
    if not side.is_file():
        return {}
    try:
        return json.loads(side.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}


def should_analyze(evidence: dict[str, Any], text_len: int) -> tuple[bool, str]:
    """结构化预审：没有证据的报告不值得花 API 成本。"""
    if not evidence:
        return (text_len > 500, "无结构化证据，按篇幅判断")
    kind = evidence.get("kind")
    tags = evidence.get("risk_tags") or []
    errors = evidence.get("query_errors") or []

    if kind == "exhausted":
        # 报告里已经写明"数据源里没有答案"，交给模型只会把同一句话换个说法。
        return False, "数据源已穷尽，没有可研判的新证据"

    if kind == "device_only":
        # 已经定位到设备（MAC / 交换机端口），缺的只是账号。这是设备属性问题，
        # 不是攻击叙事问题，交给模型只会让它重复报告里已有的结论。
        return False, "已定位到设备，无账号；不需要模型研判"

    if kind == "unresolved":
        # 独立公网服务器对外大量攻击时值得研判；单点事件则不必
        if evidence.get("is_nat_carrier", True):
            return False, "身份未归属且无法排除是 CGNAT 用户，证据不足"
        if evidence.get("dests", 0) >= 3 or evidence.get("kinds", 0) >= 5:
            return True, f"公网服务器对外攻击（{evidence.get('dests')} 个目标 / {evidence.get('kinds')} 类手法）"
        return False, "身份未归属，且对外行为规模不足以研判"

    if kind == "outbound":
        if not evidence.get("flow_rows") and not evidence.get("alert_total"):
            return False, "既无外联流量也无告警"
        if evidence.get("total_out_bytes", 0) < 1024 * 1024 and not tags:
            return False, "外发流量极小且无风险标签"
        return True, "存在外联证据"

    if kind in ("inbound", "lateral"):
        if evidence.get("attack_rows", 0) <= 1 and evidence.get("spread_targets", 0) <= 1:
            return False, "仅单条告警且无扩散"
        return True, "存在攻击面证据"

    return True, "未知类型，交由模型判断"


# --------------------------------------------------------------------------
# 报告装载与截断
# --------------------------------------------------------------------------
def _split_by_section(text: str) -> list[str]:
    """按二级标题切块，截断时尽量不切断小节。"""
    blocks: list[str] = []
    current: list[str] = []
    for line in text.splitlines(keepends=True):
        if line.startswith("## ") and current:
            blocks.append("".join(current))
            current = [line]
        else:
            current.append(line)
    if current:
        blocks.append("".join(current))
    return blocks


def fit_report(text: str, limit: int) -> tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    blocks = _split_by_section(text)
    kept: list[str] = []
    used = 0
    for block in blocks:
        if used + len(block) > limit:
            break
        kept.append(block)
        used += len(block)
    note = f"\n\n> [系统提示] 报告超出 {limit} 字符上限，已按章节截断，后续章节未提供给模型。\n"
    return "".join(kept) + note, True


def cache_key(text: str, kind: str) -> str:
    return hashlib.sha256((kind + "\x00" + text).encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------
# 调用
# --------------------------------------------------------------------------
def _client():
    from openai import OpenAI

    return OpenAI(
        api_key=config.LLM_API_KEY,
        base_url=config.LLM_BASE_URL,
        timeout=config.LLM_TIMEOUT,
        max_retries=config.LLM_MAX_RETRIES,
    )


def build_messages(evidence: dict[str, Any], report_text: str) -> tuple[str, str]:
    kind = evidence.get("kind", "unknown")
    system = INBOUND_SYSTEM if kind in ("inbound", "lateral") else OUTBOUND_SYSTEM
    summary = {
        k: v
        for k, v in evidence.items()
        if k in {
            "kind", "subject", "attacker", "alert_time", "window", "confidence",
            "victim_identity", "attack_rows", "distinct_attackers", "spread_targets",
            "banned", "flow_rows", "alert_total", "total_out_bytes",
            "public_ips", "nat_pair_count", "nat_truncated", "risk_tags", "query_errors",
            "direction", "dests", "kinds", "is_nat_carrier", "event_count",
        }
    }
    user = (
        "以下是自动化分析脚本产出的《基础溯源报告》，以及同一批次的结构化证据摘要。\n"
        "请据此撰写《最终安全事件研判报告》。\n\n"
        f"### 结构化证据\n```json\n{json.dumps(summary, ensure_ascii=False, indent=2)}\n```\n\n"
        f"### 基础溯源报告\n{report_text}"
    )
    return system, user


def _apply_graph_spec(content: str, report_path: Path) -> tuple[str, str]:
    """把模型附的图规格摘掉并归档，**绝不拿它画图**。

    图只有一个权威版本：analyze_* 用结构化证据确定性生成、经 self_check 自查的
    那一张。模型给的规格最多只能校验到「结构合法」（节点/连线/层数），校验不到
    「这些 IP 和账号是不是真的存在于证据里」——拿它覆盖同名 PNG，等于把一段
    未经核实的内容伪装成证据挂到报告开头。所以这里只做两件事：

      1. 把 ```json graph 块从正文里摘干净（读者不该看到机器字段）；
      2. 规格另存成 <报告名>.graph.json 留档，供人工比对模型"想画什么"。

    返回 (正文, 说明)。
    """
    body, spec = graph.strip_spec(content)
    if spec is None:
        return content, "未提供规格，图用确定性版本"
    try:
        model = graph.from_spec(spec)
    except graph.SpecError as exc:
        utils.record_error("graph", "llm-spec", f"规格被拒：{exc}")
        return body, f"规格不合法（{exc}），已丢弃，图用确定性版本"
    side = report_path.with_name(report_path.stem + ".graph.json")
    try:
        side.write_text(json.dumps(spec, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError as exc:
        return body, f"规格归档失败：{exc}，图用确定性版本"
    return body, (f"模型规格已归档为 {side.name}（{len(model.nodes)} 节点 / "
                  f"{len(model.edges)} 连线），**未用于绘图**，图仍用确定性版本")


def _with_graph(content: str, report_path: Path) -> str:
    """研判报告也带上溯源图——图最能让人一眼看懂链路，别让它在二次加工时丢掉。"""
    png = report_path.with_name(report_path.stem + ".png")
    if not png.is_file():
        return content
    return f"![溯源图]({png.name})\n\n{content}"


def analyze_file(report_path: Path, dry_run: bool = False, force: bool = False) -> dict[str, Any]:
    name = report_path.name
    final_path = report_path.with_name(f"FINAL_REPORT_{name}")
    result = {"report": str(report_path), "status": "", "final": str(final_path)}

    if final_path.exists() and not force:
        result["status"] = "skipped: 已存在最终报告"
        return result

    evidence = load_evidence(report_path)
    text = report_path.read_text(encoding="utf-8")
    ok, reason = should_analyze(evidence, len(text))
    result["precheck"] = reason
    if not ok:
        result["status"] = f"skipped: {reason}"
        return result

    kind = evidence.get("kind", "unknown")
    fitted, truncated = fit_report(text, config.LLM_MAX_CHARS)
    key = cache_key(fitted, kind)
    cache = report_path.parent / CACHE_DIRNAME / f"{key}.md"
    if cache.is_file() and not force:
        final_path.write_text(_with_graph(cache.read_text(encoding="utf-8"), report_path),
                              encoding="utf-8")
        result["status"] = "cached: 命中历史结果"
        return result

    if dry_run:
        result["status"] = f"dry-run: 将调用模型（{kind}，{len(fitted)} 字符，截断={truncated}）"
        return result

    if not config.LLM_API_KEY:
        result["status"] = "skipped: 未配置 LLM_API_KEY"
        return result

    system, user = build_messages(evidence, fitted)
    started = time.time()
    try:
        client = _client()
        resp = client.chat.completions.create(
            model=config.LLM_MODEL,
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            temperature=0.3,
        )
        content = resp.choices[0].message.content or ""
    except Exception as exc:  # noqa: BLE001 - 单份失败不影响整批
        result["status"] = f"error: {type(exc).__name__}: {exc}"
        return result

    # 摘除并归档可选的模型图规格（始终保留确定性生成的 PNG 溯源图）
    body_only, graph_note = _apply_graph_spec(content, report_path)
    result["graph"] = graph_note

    # 缓存仅存不含顶图的纯正文，避免命中缓存时被 _with_graph 二次重复插图！
    utils.ensure_dir(cache.parent)
    cache.write_text(body_only, encoding="utf-8")

    # 把溯源图挂到最终研判报告最前面
    final_content = _with_graph(body_only, report_path)
    final_path.write_text(final_content, encoding="utf-8")
    result.update(
        status="ok",
        elapsed=round(time.time() - started, 1),
        chars=len(final_content),
        model=config.LLM_MODEL,
    )
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LLM 研判")
    parser.add_argument("--dir", default=config.REPORT_DIR)
    parser.add_argument("--file", help="只处理指定报告")
    parser.add_argument("--dry-run", action="store_true", help="只做预审，不调用模型")
    parser.add_argument("--force", action="store_true", help="忽略缓存与已有结果")
    args = parser.parse_args(argv)

    if args.file:
        targets = [Path(args.file)]
    else:
        base = Path(args.dir)
        if not base.is_dir():
            print(f"[!] 目录不存在: {base}")
            return 1
        targets = sorted(
            p for p in base.rglob("*.md")
            if not p.name.startswith("FINAL_REPORT_")
            and CACHE_DIRNAME not in p.parts
            and not any(part.startswith(("_", ".")) for part in p.parts)
        )

    if not targets:
        print("[!] 没有找到基础报告")
        return 0

    ok = skipped = failed = 0
    for path in targets:
        res = analyze_file(path, dry_run=args.dry_run, force=args.force)
        status = res["status"]
        if status.startswith("ok"):
            ok += 1
        elif status.startswith(("skipped", "cached", "dry-run")):
            skipped += 1
        else:
            failed += 1
        print(f"[{status.split(':')[0]}] {path.name} — {status}")
        if res.get("final") and Path(res["final"]).is_file() and status.startswith("ok"):
            print(f"        -> {res['final']}")

    print(f"\n[√] 完成：研判 {ok} / 跳过 {skipped} / 失败 {failed}")
    return 0 if failed == 0 else 2


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())