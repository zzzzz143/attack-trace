"""溯源图：把一条告警的「身份—网络—行为」链路画成一张图。

只画结构，不画流量。三条链路各有固定画法：

  出向  账号/设备 → CGNAT 私网 → 公网出口 → 外部目标
  入向  外部攻击者 → 受害资产 → 资产归属(账号/MAC/位置)
  未归属 公网服务器 → 当日触达的多个目标

为什么用 Pillow 而不是 Mermaid / Graphviz：
  * Mermaid 依赖阅读器渲染，拷进 Word 或截图发群里就没了；
  * Graphviz 要额外装二进制，部署环境不一定有；
  * SVG 在部分 Markdown 阅读器里被当脚本拦截。
Pillow 是已有依赖（requirements 里本来就有），中文用系统自带雅黑，出 PNG 到处能看。
同时额外输出一份 .mmd 源码，需要改图的人可以直接拿去 Mermaid 里编辑。
"""

from __future__ import annotations

import json
import re
from datetime import datetime

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw, ImageFont

import config
from utils import is_cgnat, record_error

# --------------------------------------------------------------------------
# 配色：按节点语义固定，读者不需要看图例也能猜个大概
# --------------------------------------------------------------------------
PALETTE: dict[str, tuple[str, str, str]] = {
    # kind: (描边, 填充, 文字)
    "account":  ("#1A5FB4", "#E8F0FC", "#123E73"),
    "device":   ("#2E7D32", "#E8F5E9", "#1B4D1E"),
    "cgnat":    ("#6A1B9A", "#F3E8FA", "#4A1259"),
    "public":   ("#00695C", "#E0F2F1", "#004D40"),
    "external": ("#B3261E", "#FDECEA", "#7A1912"),
    "target":   ("#8D4E00", "#FFF4E5", "#5C3400"),
    "unknown":  ("#5F6368", "#F1F3F4", "#3C4043"),
}

EDGE_COLORS = {
    "attack": "#B3261E",
    "nat": "#00695C",
    "identity": "#1A5FB4",
    "session": "#8D4E00",
    "spread": "#9AA0A6",
}

NODE_W = 250
NODE_H = 104
GAP_X = 152
GAP_Y = 26
MARGIN = 44
HEADER_H = 96
FOOTER_H = 64
RADIUS = 12
LABEL_MAX_W = 116


@dataclass
class Node:
    key: str
    title: str
    sub: str = ""
    kind: str = "unknown"
    layer: int = 0


@dataclass
class Edge:
    src: str
    dst: str
    label: str = ""
    kind: str = "identity"


@dataclass
class Model:
    title: str
    nodes: list[Node] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    caption: str = ""
    footer: str = ""

    def add(self, key: str, title: str, sub: str = "", kind: str = "unknown", layer: int = 0) -> str:
        self.nodes.append(Node(key=key, title=title, sub=sub, kind=kind, layer=layer))
        return key

    def link(self, src: str, dst: str, label: str = "", kind: str = "identity") -> None:
        self.edges.append(Edge(src=src, dst=dst, label=label, kind=kind))


# --------------------------------------------------------------------------
# 字体
# --------------------------------------------------------------------------
_FONT_CACHE: dict[tuple[str, int], ImageFont.FreeTypeFont] = {}
_FONT_FILES = {
    "regular": ("msyh.ttc", "simhei.ttf", "simsun.ttc"),
    "bold": ("msyhbd.ttc", "simhei.ttf", "msyh.ttc"),
}


def _font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    key = ("bold" if bold else "regular", size)
    if key in _FONT_CACHE:
        return _FONT_CACHE[key]
    for name in _FONT_FILES[key[0]]:
        path = Path(r"C:\Windows\Fonts") / name
        if path.is_file():
            try:
                font = ImageFont.truetype(str(path), size, index=0)
                _FONT_CACHE[key] = font
                return font
            except OSError:
                continue
    font = ImageFont.load_default(size)
    _FONT_CACHE[key] = font
    return font


def _wrap(text: str, font: ImageFont.FreeTypeFont, max_width: int) -> list[str]:
    """按像素宽度断行：先按显式换行切段，再逐段按宽度折断。"""
    if not text:
        return []
    lines: list[str] = []
    for para in str(text).split("\n"):
        para = para.strip()
        if not para:
            continue
        current = ""
        for chunk in _chunks(para):
            trial = current + chunk
            if font.getlength(trial) <= max_width or not current:
                current = trial
            else:
                lines.append(current)
                current = chunk
        if current:
            lines.append(current)
    # 单段超宽（如长域名、长规则名）时再折一次，优先在分隔符处断开
    out: list[str] = []
    for line in lines:
        if font.getlength(line) <= max_width:
            out.append(line)
            continue
        out.extend(_break_long(line, font, max_width))
    return out


def _break_long(text: str, font: ImageFont.FreeTypeFont, max_width: int) -> list[str]:
    """把放不下的长串折成多行，尽量在 _ - . / : 处断。

    告警名多是 `Proxy_Tool_ZeroTier_Udp_Traffic_Analysis_Request` 这种下划线串，
    逐字符硬断会切出 `Traffic_An` + `alysis_Request`，读起来像拼写错误；
    退到最近的分隔符处断，既好读、OCR 也不容易把两半当成两个词。
    """
    out: list[str] = []
    rest = text
    while font.getlength(rest) > max_width:
        cut = 0
        for i in range(1, len(rest) + 1):
            if font.getlength(rest[:i]) <= max_width:
                cut = i
            else:
                break
        if cut <= 0:  # 单个字符都放不下，只能硬塞
            cut = 1
        window = rest[:cut]
        best = max((window.rfind(c) for c in "_-./:"), default=-1)
        if best >= 3:  # 太靠前就不用，否则切出一截很短的残片
            cut = best + 1
        out.append(rest[:cut])
        rest = rest[cut:]
    if rest:
        out.append(rest)
    return out


_PAIRS = {"（": "）", "(": ")", "【": "】", "《": "》", "「": "」"}


def _chunks(text: str) -> list[str]:
    """把文本切成断行单位：中文单字、英文/数字按连续串、括号内容整段。

    括号必须整段不可分：`账号 1.2.3.4（固定IP用户）` 若按单字折行，
    会断成 `（固定IP用` + `户）`，一行一个半括号，很难看也不好读。
    """
    out: list[str] = []
    buf = ""
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        close = _PAIRS.get(ch)
        if close:
            j = text.find(close, i + 1)
            # 括号内最多 20 字，太长的（比如整句解释）不强求整段
            if j != -1 and j - i <= 20:
                if buf:
                    out.append(buf)
                    buf = ""
                out.append(text[i:j + 1])
                i = j + 1
                continue
        if ord(ch) < 128 and ch not in " ":
            buf += ch
        else:
            if buf:
                out.append(buf)
                buf = ""
            out.append(ch)
        i += 1
    if buf:
        out.append(buf)
    return out


# --------------------------------------------------------------------------
# 绘图原语
# --------------------------------------------------------------------------
def _dashed_line(draw: ImageDraw.ImageDraw, p1: tuple[float, float], p2: tuple[float, float],
                 fill: str, width: int = 2, dash: int = 7, gap: int = 5) -> None:
    x1, y1 = p1
    x2, y2 = p2
    total = ((x2 - x1) ** 2 + (y2 - y1) ** 2) ** 0.5
    if total == 0:
        return
    ux, uy = (x2 - x1) / total, (y2 - y1) / total
    pos = 0.0
    while pos < total:
        end = min(pos + dash, total)
        draw.line([(x1 + ux * pos, y1 + uy * pos), (x1 + ux * end, y1 + uy * end)],
                  fill=fill, width=width)
        pos = end + gap


def _arrow(draw: ImageDraw.ImageDraw, p1: tuple[float, float], p2: tuple[float, float],
           color: str, width: int = 2, dashed: bool = False, head: int = 10) -> None:
    (x1, y1), (x2, y2) = p1, p2
    total = ((x2 - x1) ** 2 + (y2 - y1) ** 2) ** 0.5
    if total == 0:
        return
    ux, uy = (x2 - x1) / total, (y2 - y1) / total
    base = (x2 - ux * head, y2 - uy * head)
    if dashed:
        _dashed_line(draw, p1, base, color, width)
    else:
        draw.line([p1, base], fill=color, width=width)
    left = (base[0] - uy * head * 0.45, base[1] + ux * head * 0.45)
    right = (base[0] + uy * head * 0.45, base[1] - ux * head * 0.45)
    draw.polygon([(x2, y2), left, right], fill=color)


def _edge_label_box(text: str, center: tuple[float, float]) -> tuple[tuple[float, float, float, float], list[str]]:
    """计算连线标签的包围盒（与绘制逻辑共用，便于几何自检）。"""
    font = _font(12)
    lines = _wrap(text, font, LABEL_MAX_W)
    box_w = max((font.getlength(line) for line in lines), default=0) + 12
    line_h = 16
    box_h = line_h * len(lines) + 6
    x, y = center
    return (x - box_w / 2, y - box_h / 2, x + box_w / 2, y + box_h / 2), lines


def _title_lines(title: str) -> tuple[list[str], int]:
    """标题优先用 15px 排；一行放不下就降到 13px，仍放不下才折成两行。

    标题占两行会把副标题的可用行数从 4 压到 3，位置那行就被挤掉
    （`账号 1.2.3.4（固定IP用户）` 这种长账号最容易触发）。
    降一号字能换来一整行副标题，信息比字号重要。
    """
    for size in (15, 13):
        lines = _wrap(title, _font(size, bold=True), NODE_W - 36)
        if len(lines) <= 1:
            return lines[:2], size
    return lines[:2], 13


def _node_lines(node: Node) -> tuple[list[str], list[str], int]:
    """节点内的文字行：标题最多 2 行，副标题按剩余高度给行数。

    版式是垂直居中的，标题占 20px、副标题占 16px，总高必须留出上下各 7px，
    否则行数一多文字就贴到边框上（标题 2 行 + 副标题 4 行正好等于节点高度）。
    返回标题用的字号，渲染时必须用同一个字号，否则算出来的行数和画出来的不一致。
    """
    title_lines, title_size = _title_lines(node.title)
    budget = NODE_H - 14
    max_sub = max(0, (budget - 20 * len(title_lines)) // 16)
    sub_lines = _wrap(node.sub, _font(12), NODE_W - 36)[:max_sub]
    return title_lines, sub_lines, title_size


def layout(model: Model) -> dict[str, Any]:
    """把模型算成几何：节点矩形、连线端点、标签矩形。

    单独抽出来是为了能自检——看不到图的时候，只能靠断言保证版式不塌
    （节点不重叠、标签不压框、文字不溢出）。
    """
    layers: dict[int, list[Node]] = {}
    for node in model.nodes:
        layers.setdefault(node.layer, []).append(node)
    if not layers:
        raise ValueError("溯源图为空")

    max_layer = max(layers)
    max_rows = max(len(v) for v in layers.values())
    content_h = max_rows * NODE_H + (max_rows - 1) * GAP_Y
    width = MARGIN * 2 + (max_layer + 1) * NODE_W + max_layer * GAP_X
    height = HEADER_H + content_h + FOOTER_H + MARGIN

    rects: dict[str, tuple[float, float, float, float]] = {}
    text_layout: dict[str, tuple[list[str], list[str]]] = {}
    for layer, nodes in layers.items():
        layer_h = len(nodes) * NODE_H + (len(nodes) - 1) * GAP_Y
        top = HEADER_H + (content_h - layer_h) / 2
        x = MARGIN + layer * (NODE_W + GAP_X)
        for i, node in enumerate(nodes):
            y = top + i * (NODE_H + GAP_Y)
            rects[node.key] = (x, y, x + NODE_W, y + NODE_H)
            text_layout[node.key] = _node_lines(node)

    arrows: list[dict[str, Any]] = []
    labels: list[dict[str, Any]] = []
    for edge in model.edges:
        if edge.src not in rects or edge.dst not in rects:
            continue
        sx, sy, sr, sb = rects[edge.src]
        dx, dy, dr, db = rects[edge.dst]
        if abs(sx - dx) < 1:
            continue
        p1 = (sr, (sy + sb) / 2)
        p2 = (dx, (dy + db) / 2)
        arrows.append({"edge": edge, "p1": p1, "p2": p2})
        if edge.label:
            box, lines = _edge_label_box(edge.label, ((p1[0] + p2[0]) / 2, (p1[1] + p2[1]) / 2))
            labels.append({"rect": box, "lines": lines, "edge": edge})

    return {"size": (width, height), "rects": rects, "text": text_layout,
            "arrows": arrows, "labels": labels, "content_h": content_h}


def render(model: Model, out_png: str | Path) -> Path:
    out_png = Path(out_png)
    geo = layout(model)
    img = _draw(model, geo)
    out_png.parent.mkdir(parents=True, exist_ok=True)
    img.save(out_png, "PNG", optimize=True)
    return out_png


def _draw(model: Model, geo: dict[str, Any]) -> Image.Image:
    """按几何把图真正画出来。抽出来是为了自检能拿到同一张图去量像素。"""
    width, height = geo["size"]
    rects, text_layout = geo["rects"], geo["text"]

    img = Image.new("RGB", (width, height), "#FFFFFF")
    draw = ImageDraw.Draw(img)

    # 顶部标题
    draw.text((MARGIN, 30), model.title, font=_font(21, bold=True), fill="#202124")
    if model.caption:
        draw.text((MARGIN, 62), model.caption, font=_font(13), fill="#5F6368")
    draw.line([(MARGIN, HEADER_H - 12), (width - MARGIN, HEADER_H - 12)], fill="#E0E0E0", width=1)

    # 先画线，再画节点，避免线压住盒子
    for item in geo["arrows"]:
        edge = item["edge"]
        color = EDGE_COLORS.get(edge.kind, EDGE_COLORS["identity"])
        _arrow(draw, item["p1"], item["p2"], color, width=2, dashed=edge.kind == "spread")

    for lab in geo["labels"]:
        color = EDGE_COLORS.get(lab["edge"].kind, EDGE_COLORS["identity"])
        x0, y0, x1, y1 = lab["rect"]
        draw.rounded_rectangle([x0, y0, x1, y1], radius=5, fill="#FFFFFF",
                               outline=color, width=1)
        line_h = 16
        for i, line in enumerate(lab["lines"]):
            draw.text(((x0 + x1) / 2, y0 + 3 + i * line_h + line_h / 2), line,
                      font=_font(12), fill=color, anchor="mm")

    for node in model.nodes:
        x0, y0, x1, y1 = rects[node.key]
        stroke, fill, text_color = PALETTE.get(node.kind, PALETTE["unknown"])
        draw.rounded_rectangle([x0, y0, x1, y1], radius=RADIUS,
                               fill=fill, outline=stroke, width=2)
        draw.rounded_rectangle([x0, y0, x0 + 6, y1], radius=RADIUS, fill=stroke)

        title_lines, sub_lines, title_size = text_layout[node.key]
        title_font = _font(title_size, bold=True)
        sub_font = _font(12)
        title_h, sub_h = 20, 16
        total_h = len(title_lines) * title_h + len(sub_lines) * sub_h
        cy = y0 + (NODE_H - total_h) / 2
        for line in title_lines:
            draw.text((x0 + 20, cy + title_h / 2), line, font=title_font,
                      fill=text_color, anchor="lm")
            cy += title_h
        for line in sub_lines:
            draw.text((x0 + 20, cy + sub_h / 2), line, font=sub_font,
                      fill="#5F6368", anchor="lm")
            cy += sub_h

    if model.footer:
        draw.line([(MARGIN, height - FOOTER_H + 6), (width - MARGIN, height - FOOTER_H + 6)],
                  fill="#E0E0E0", width=1)
        for i, line in enumerate(_wrap(model.footer, _font(12), width - MARGIN * 2)[:2]):
            draw.text((MARGIN, height - FOOTER_H + 20 + i * 18), line,
                      font=_font(12), fill="#80868B")

    return img


def self_check(model: Model) -> list[str]:
    """量自己画出来的图，返回版式问题清单（空列表 = 没问题）。

    看不到图的时候，只能靠量像素来保证版式没塌。这里查的是"画完才知道"的东西：
    文字是否贴边、连线标签是否压住方框、画布四周是否被占满。
    节点不重叠、文字行数这些由 layout() 保证，不重复检查。
    """
    geo = layout(model)
    img = _draw(model, geo)
    px = img.load()
    width, height = img.size
    problems: list[str] = []

    def ink(x0: int, y0: int, x1: int, y1: int) -> int:
        n = 0
        for y in range(max(0, y0), min(height, y1)):
            for x in range(max(0, x0), min(width, x1)):
                r, g, b = px[x, y]
                if (r + g + b) / 3 < 150:
                    n += 1
        return n

    for node in model.nodes:
        x0, y0, x1, y1 = (int(v) for v in geo["rects"][node.key])
        # 让开边框(2px)与左侧色条(6px)：文字不该出现在这些带子里
        if ink(x0 + 8, y1 - 8, x1 - 8, y1 - 3):
            problems.append(f"{node.title[:18]}: 文字贴到底边")
        if ink(x0 + 8, y0 + 3, x1 - 8, y0 + 8):
            problems.append(f"{node.title[:18]}: 文字贴到顶边")
        if ink(x0 + 8, y0 + 8, x1 - 8, y1 - 8) < 40:
            problems.append(f"{node.title[:18]}: 框内几乎没有字")

    for lab in geo["labels"]:
        lx0, ly0, lx1, ly1 = (int(v) for v in lab["rect"])
        for node in model.nodes:
            nx0, ny0, nx1, ny1 = (int(v) for v in geo["rects"][node.key])
            if lx0 < nx1 and nx0 < lx1 and ly0 < ny1 and ny0 < ly1:
                problems.append(f"标签「{lab['edge'].label[:12]}」压住了方框 {node.title[:14]}")
                break

    if ink(0, 0, width, 3) or ink(0, height - 3, width, height) \
            or ink(0, 0, 3, height) or ink(width - 3, 0, width, height):
        problems.append("画布四周被内容占满，缺少留白")

    return problems


def to_mermaid(model: Model) -> str:
    """同一份模型导出 Mermaid，方便人工改图后贴进文档。"""
    lines = ["flowchart LR"]
    ids: dict[str, str] = {}
    for i, node in enumerate(model.nodes):
        # 按序号生成 id，避免同一 key 重复出现时产生重名节点
        nid = f"n{i}"
        ids.setdefault(node.key, nid)
        label = node.title.replace('"', "'").replace("\n", "<br/>")
        if node.sub:
            label += "<br/>" + node.sub.replace('"', "'").replace("\n", "<br/>")
        lines.append(f'    {nid}["{label}"]')
    for edge in model.edges:
        if edge.src not in ids or edge.dst not in ids:
            continue
        label = edge.label.replace('"', "'")
        arrow = "-.->" if edge.kind == "spread" else "-->"
        lines.append(f'    {ids[edge.src]} {arrow}|"{label}"| {ids[edge.dst]}')
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# 三种链路的模型构造
# --------------------------------------------------------------------------
def _span(first: Any, last: Any) -> str:
    """把首末时间压成一行跨度，图上用。同一天只写时分，跨天补日期。"""
    try:
        t0 = datetime.strptime(str(first)[:19], "%Y-%m-%d %H:%M:%S")
        t1 = datetime.strptime(str(last)[:19], "%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return ""
    if t1 < t0:
        t0, t1 = t1, t0
    mins = int((t1 - t0).total_seconds() // 60)
    if mins < 1:
        # 同一分钟内的命中写成跨度会变成 "23:44~23:44 · 0m"，不如直接给时刻
        return f"{t0:%H:%M} 单次"
    dur = f"{mins // 60}h{mins % 60:02d}m" if mins >= 60 else f"{mins}m"
    if t0.date() == t1.date():
        return f"{t0:%H:%M}~{t1:%H:%M} · {dur}"
    return f"{t0:%m-%d %H:%M} → {t1:%m-%d %H:%M} · {dur}"


def build_outbound(
    username: str,
    identity: dict[str, Any] | None,
    lives: list[dict[str, Any]],
    nat_rows: list[dict[str, Any]],
    flows: list[list[str]],
    alerts: list[list[str]],
    *,
    window: str,
    confidence: str,
    probe_ip: str | None = None,
    direct_hit: bool = False,
    devices: dict[str, list[tuple[str, str, str, str]]] | None = None,
) -> Model:
    identity = identity or {}
    extra_note = ""
    model = Model(
        title=f"外联溯源图：{username}",
        caption="读法：左边是身份，右边是行为。箭头写可核对的数字，方框第二行是该段链路的活跃时段。",
    )

    mac = identity.get("mac") or "MAC 未查到"
    location = identity.get("location") or "位置未查到"
    devices = devices or {}
    macs = []
    for rows in devices.values():
        for row in rows:
            if row and row[0] and row[0] not in macs:
                macs.append(row[0])
    dev_line = ""
    if len(macs) > 1:
        # 一个账号多台设备是正常现象，但必须写出来：
        # 否则读者会把"同一账号的多个 IP"理解成"同一台设备同时用多个地址"
        dev_line = f"\n本窗口 {len(macs)} 台设备（MAC 不同）"
    model.add("account", f"账号 {username}", f"{mac}\n{location}{dev_line}", "account", 0)

    # 这个账号可能同时有 11 个 CGNAT 地址、11 个公网出口，全画进去没法看。
    # 先挑出占端口最多的几个出口，再把它们的上游私网地址带出来，
    # 保证每条连线两端都在图上——否则会出现悬空的框（有出边没有入边）。
    cgnat_stats: dict[str, int] = {}
    cgnat_span: dict[str, tuple[str, str]] = {}
    for life in lives:
        ip = life.get("ip")
        if ip:
            cgnat_span[ip] = (life.get("start") or "", life.get("end") or "")
    for row in nat_rows:
        ip = row.get("cgnat_ip")
        if ip:
            cgnat_stats[ip] = cgnat_stats.get(ip, 0) + 1

    # 图只画**本次告警真正经过**的那条链。同一个账号可能既在固定 IP 上登录，
    # 又从 CGNAT 地址出网；把两者串成一条链会把 A 的 MAC 接到 B 的会话上。
    dropped_rows = 0
    if probe_ip and not direct_hit:
        # probe_ip 可能是内网地址（直连命中）也可能是公网出口（CGNAT 命中），
        # 两种都试一下，能收敛到本次告警那一跳就收敛
        same = [r for r in nat_rows if str(r.get("cgnat_ip")) == str(probe_ip)]
        if not same:
            same = [r for r in nat_rows if str(r.get("nat_ip")) == str(probe_ip)]
        if same:
            dropped_rows = len(nat_rows) - len(same)
            nat_rows = same
        cgnat_stats = {ip: n for ip, n in cgnat_stats.items() if ip == probe_ip} or cgnat_stats

    public_stats: dict[str, dict[str, Any]] = {}
    for row in nat_rows:
        ip = row.get("nat_ip")
        if not ip:
            continue
        slot = public_stats.setdefault(
            ip, {"ports": 0, "flows": 0, "cgnat": row.get("cgnat_ip"), "first": "", "last": ""}
        )
        slot["ports"] += 1
        slot["flows"] += int(row.get("flows") or 0)
        first, last = str(row.get("first") or ""), str(row.get("last") or "")
        if first and (not slot["first"] or first < slot["first"]):
            slot["first"] = first
        if last and last > slot["last"]:
            slot["last"] = last
    top_public = sorted(public_stats, key=lambda k: public_stats[k]["ports"], reverse=True)[:3]

    top_cgnat: list[str] = []
    for ip in top_public:
        parent = public_stats[ip]["cgnat"]
        if parent and parent not in top_cgnat:
            top_cgnat.append(parent)
    for ip in sorted(cgnat_stats, key=lambda k: cgnat_stats[k], reverse=True):
        if len(top_cgnat) >= 2:
            break
        if ip not in top_cgnat:
            top_cgnat.append(ip)

    if direct_hit and probe_ip:
        # 本次告警来自固定/直连地址：链就是「本机 → 目的」，不经过 NAT
        span = _span(*cgnat_span.get(probe_ip, ("", "")))
        sub = "直连地址 · 未经过 NAT"
        if span:
            sub += f"\n{span}"
        model.add(f"static:{probe_ip}", probe_ip, sub, "public", 2)
        model.link("account", f"static:{probe_ip}", "本机地址", "identity")
        top_cgnat = []
        public_stats = {}
        top_public = [probe_ip]
        if nat_rows:
            extra_note = (
                f"该账号另有 CGNAT 会话（{len(cgnat_stats)} 个私网地址），"
                "不属于本次告警链路，未画出"
            )
        pub_keys_override = [f"static:{probe_ip}"]
    else:
        pub_keys_override = None

    for ip in top_cgnat:
        span = _span(*cgnat_span.get(ip, ("", "")))
        sub = f"CGNAT 私网 · 映射 {cgnat_stats.get(ip, 0)} 条"
        dev_mac = ""
        for row in devices.get(ip) or []:
            if row and row[0]:
                dev_mac = row[0]
                break
        if dev_mac:
            sub += f"\n设备 {dev_mac}"
        if span:
            sub += f"\n{span}"
        model.add(f"cgnat:{ip}", ip, sub, "cgnat", 1)
        model.link("account", f"cgnat:{ip}", "认证登录", "identity")

    for ip in top_public:
        slot = public_stats.get(ip)
        if slot is None:
            continue
        span = _span(slot["first"], slot["last"])
        sub = f"公网出口 · 映射 {slot['ports']} 端口 / {slot['flows']} 会话"
        if span:
            sub += f"\n{span}"
        model.add(f"public:{ip}", ip, sub, "public", 2)
        if slot["cgnat"] in top_cgnat:
            model.link(f"cgnat:{slot['cgnat']}", f"public:{ip}", "NAT 转换", "nat")

    if dropped_rows and not extra_note:
        extra_note = f"另有 {dropped_rows} 条其他地址的 NAT 映射，不属于本次链路，未画出"
    if len(cgnat_stats) > len(top_cgnat) or len(public_stats) > len(top_public):
        extra_note = (
            f"另有 {max(0, len(cgnat_stats) - len(top_cgnat))} 个私网地址、"
            f"{max(0, len(public_stats) - len(top_public))} 个出口未画出，见报告表格"
        )

    # 目标：先按 (目标,端口) 聚合告警，同一目标同一端口的不同手法合并成一个节点，
    # 否则会出现两个同名节点互相压框、连出两条重复的线
    target_map: dict[tuple[str, str], dict[str, Any]] = {}
    for row in alerts:
        if len(row) < 8:
            continue
        key = (row[1], row[2])
        slot = target_map.setdefault(key, {"count": 0, "attacks": [], "first": "", "last": ""})
        slot["count"] += int(row[5] or 0)
        if row[0] not in slot["attacks"]:
            slot["attacks"].append(row[0])
        if row[6] and (not slot["first"] or row[6] < slot["first"]):
            slot["first"] = row[6]
        if row[7] > slot["last"]:
            slot["last"] = row[7]
    ordered = sorted(target_map, key=lambda k: target_map[k]["count"], reverse=True)[:3]

    targets: list[tuple[tuple[str, str], dict[str, Any]]] = [(k, target_map[k]) for k in ordered]
    seen_dst = {k[0] for k in ordered}
    for row in flows:
        if len(row) < 3 or len(targets) >= 4:
            continue
        if row[0] in seen_dst:
            continue
        seen_dst.add(row[0])
        targets.append(((row[0], row[1]),
                        {"count": int(row[2] or 0), "attacks": [],
                         "first": row[7] if len(row) > 7 else "",
                         "last": row[8] if len(row) > 8 else ""}))

    pub_keys = pub_keys_override or [f"public:{ip}" for ip in top_public] or [f"cgnat:{ip}" for ip in top_cgnat] or ["account"]
    for i, ((dst, port), info) in enumerate(targets):
        key = f"target:{dst}:{port}"
        attacks = info["attacks"]
        sub = f"端口 {port}"
        sub += "\n" + (" / ".join(attacks[:2]) if attacks else f"{info['count']} 个会话")
        span = _span(info.get("first", ""), info.get("last", ""))
        if span:
            sub += f"\n{span}"
        model.add(key, dst, sub, "target", 3)
        # 目标比出口多时，多出来的挂到最后一个出口上（clamp），不要绕回第一个。
        # 绕回会连出一条从第 1 行斜穿到第 4 行的长线，标签正好压在第 3 行方框边上。
        parent = pub_keys[min(i, len(pub_keys) - 1)] if pub_keys else None
        if parent:
            label = f"告警 ×{info['count']}" if attacks else f"外联 ×{info['count']}"
            model.link(parent, key, label, "attack" if attacks else "session")

    if not targets:
        model.add("target:none", "窗口内无外联记录", "仅有认证与告警数据", "unknown", 3)
        if pub_keys:
            model.link(pub_keys[0], "target:none", "", "session")

    model.footer = (
        f"分析窗口 {window} · 关联精度 {confidence} · "
        f"数据源：认证库 / NAT 日志 / 流量日志 / IPS 告警"
        + (f" · {extra_note}" if extra_note else "")
    )
    return model


def build_inbound(
    attacker_ip: str,
    victim_ip: str,
    victim: dict[str, Any] | None,
    *,
    distinct_attackers: int,
    spread_targets: int,
    window: str,
    confidence: str,
    attacker_time: tuple[str, str] | None = None,
    victim_time: tuple[str, str] | None = None,
    account_time: tuple[str, str] | None = None,
    hits: int = 0,
    lateral: bool = False,
) -> Model:
    victim = victim or {}
    model = Model(
        title="横向溯源图：校内发起源 → 校内目标资产" if lateral else "入向溯源图：外部攻击者 → 校内资产",
        caption="读法：左边是攻击来源，右边是这台资产归谁。方框第二行是该段的活跃/被攻击时段。",
    )

    sub = ["校内发起源" if lateral else "外部攻击源"]
    span = _span(*attacker_time) if attacker_time else ""
    if span:
        sub.append(span)
    if spread_targets > 1:
        sub.append(f"窗口内触达 {spread_targets} 个校内目标")
    if distinct_attackers > 1:
        sub.append(f"该资产共遭 {distinct_attackers} 个源攻击")
    model.add("attacker", attacker_ip, "\n".join(sub[:4]), "cgnat" if (lateral and is_cgnat(attacker_ip)) else ("public" if lateral else "external"), 0)

    sub = ["受害资产"]
    span = _span(*victim_time) if victim_time else ""
    if span:
        sub.append(span)
    if hits:
        sub.append(f"窗口内 {hits} 次告警")
    model.add("victim", victim_ip, "\n".join(sub[:4]),
              "cgnat" if is_cgnat(victim_ip) else "public", 1)
    model.link("attacker", "victim", "横向攻击流量" if lateral else "攻击流量", "attack")

    if victim.get("username"):
        lines = [victim.get("mac") or "MAC 未查到"]
        span = _span(*account_time[:2]) if account_time else ""
        if span:
            # account_time = (起, 止, 来源)。来源只有「在线」说明这是 wlt_maps 的
            # 绑定有效期（静态 IP 能横跨几个月），不是在线记录，图上不能写"认证在线"。
            kinds = account_time[2] if len(account_time) > 2 else []
            binding = bool(kinds) and set(kinds) <= {"在线"}
            label = "绑定有效期" if binding else "认证在线"
            # 认证时段被窗口边界截断时会正好等于整个窗口，写成"16:39~04:39 · 12h"
            # 读者以为是窗口时间，不如直说"全程在线"
            w0, _, w1 = window.partition(" ~ ")
            if w0 and w1 and str(account_time[0])[:19] <= w0 and str(account_time[1])[:19] >= w1:
                lines.append(f"{label} · 窗口内全程" if binding else "认证在线 · 窗口内全程")
            else:
                lines.append(f"{label} {span}")
        lines.append(victim.get("location") or "位置未查到")
        model.add("account", f"账号 {victim['username']}", "\n".join(lines[:4]), "account", 2)
        model.link("victim", "account", "认证库匹配", "identity")
    else:
        model.add("account", "未归属到账号", "服务器资产 / 哑终端 / 已下线", "unknown", 2)
        model.link("victim", "account", "查无记录", "identity")

    model.footer = (
        f"分析窗口 {window} · 定位精度 {confidence} · "
        f"数据源：认证库 / IPS 告警 / 封禁记录"
    )
    return model


def build_unresolved(
    subject: str,
    *,
    peers: list[tuple] | None,
    dests: int,
    kinds: int,
    window: str,
    carrier: bool | None,
) -> Model:
    model = Model(
        title=f"未归属源的外联扩散：{subject}",
        caption="读法：这个地址查不到账号，但它对外做了什么仍然清晰。",
    )
    if carrier is None:
        sub = "NAT 出口属性未能判定（判定查询失败）"
    elif carrier:
        sub = "CGNAT 出口，但端口映射已老化"
    else:
        # 只能说到"没经过 NAT"这一步。固定 IP 终端和固定设备都不经过 NAT，
        # 图上写"服务器"等于替读者下结论，和报告措辞的口径必须一致。
        sub = "直连地址（未经过 NAT；设备/账号未判定）"
    model.add("subject", subject, sub, "external", 0)

    # 同一 (目标, 端口) 可能命中多种手法，合并成一个节点，次数相加
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for row in peers or []:
        if len(row) < 4:
            continue
        key = (str(row[0]), str(row[1]))
        slot = merged.setdefault(key, {"count": 0, "attacks": []})
        slot["count"] += int(row[3] or 0)
        if row[2] not in slot["attacks"]:
            slot["attacks"].append(row[2])

    for (dst, port), info in list(merged.items())[:4]:
        key = f"t:{dst}:{port}"
        attacks = info["attacks"]
        sub_text = f"端口 {port}\n" + (" / ".join(attacks[:2]) if attacks else "")
        model.add(key, dst, sub_text, "target", 1)
        model.link("subject", key, f"×{info['count']}", "attack")

    if not merged:
        model.add("t:none", "无对外行为记录", "", "unknown", 1)
        model.link("subject", "t:none", "", "spread")
    model.footer = (
        f"统计窗口 {window} · 当日命中 {kinds} 类告警、触达 {dests} 个外部地址 · "
        f"数据源：IPS 告警 / 认证库 / NAT 日志"
    )
    return model


def save(model: Model, report_path: str | Path) -> dict[str, str]:
    """把图存到报告同级目录，返回 {png, mmd} 路径。

    不能用 Path.with_suffix 处理含 IP 的文件名：对
    "inbound_1.2.3.4_80_20261104_101527.md" 先去掉后缀再补新后缀，
    会把 ".4_80_20261104_101527" 当成后缀替换掉，图片名被截断。
    """
    report = Path(report_path)
    png = report.with_name(report.stem + ".png")
    mmd = report.with_name(report.stem + ".mmd")
    # 画完先自查：版式问题不能拖垮报告，但必须留下痕迹（写进数据完整性那一节）
    try:
        problems = self_check(model)
        for msg in problems:
            record_error("graph", f"版式自查 {png.name}", msg)
    except Exception as exc:  # noqa: BLE001 - 自查本身失败也不能影响出图
        record_error("graph", "版式自查", f"{type(exc).__name__}: {exc}")
    render(model, png)
    try:
        mmd.write_text(to_mermaid(model), encoding="utf-8")
    except OSError:
        mmd = Path("")
    return {"png": str(png), "mmd": str(mmd) if mmd else ""}


def should_draw(risk_score: Any) -> bool:
    """高价值才画图：每张 PNG 约 40~60KB，一天上万条报告全画不现实。"""
    if not config.GRAPH_ENABLED:
        return False
    if risk_score is None:
        return True
    try:
        return int(risk_score) >= config.GRAPH_MIN_SCORE
    except (TypeError, ValueError):
        return True


# --------------------------------------------------------------------------
# 图规格：给大模型用的受控画图接口
# --------------------------------------------------------------------------
KINDS = set(PALETTE)
EDGE_KINDS = set(EDGE_COLORS)
MAX_NODES = 14
MAX_LAYERS = 6

SPEC_HINT = """溯源图规格（放在报告末尾，可选）：
```json graph
{"title": "…", "caption": "…",
 "nodes": [{"id": "n1", "layer": 0, "kind": "account", "title": "账号 xxx", "sub": "MAC …"}],
 "edges": [{"from": "n1", "to": "n2", "kind": "identity", "label": "认证登录"}]}
```
约束：layer 从 0 开始逐层递增；kind ∈ account/device/cgnat/public/external/target/unknown；
边的 kind ∈ identity/nat/attack/session/spread；节点 ≤ 14 个，层数 ≤ 6；
title 写标识（IP/账号），sub 写该段的证据（端口数、时段、位置），不要写形容词；
只能用证据里出现过的 IP 和账号。除这个 json 块外不要再输出别的内容。"""


class SpecError(ValueError):
    """图规格不合法。"""


def from_spec(spec: dict[str, Any]) -> Model:
    """把大模型给的 JSON 规格转成 Model，只做**结构**校验。

    校验得到的：节点 id 唯一、kind/layer 合法、边指向已有节点、规模不超限。
    校验不到的：title/sub 里写的 IP 和账号是不是证据里真有的——这里没有。
    所以这个函数**不用于出图**（图一律用确定性版本），只用于给模型规格做一次
    存档前的合法性检查：不合法的直接丢掉，不留垃圾文件。
    """
    if not isinstance(spec, dict):
        raise SpecError("规格必须是对象")
    nodes_raw = spec.get("nodes")
    if not isinstance(nodes_raw, list) or not nodes_raw:
        raise SpecError("nodes 缺失或为空")
    if len(nodes_raw) > MAX_NODES:
        raise SpecError(f"节点数 {len(nodes_raw)} 超过上限 {MAX_NODES}")

    model = Model(title=str(spec.get("title") or "溯源图")[:60],
                  caption=str(spec.get("caption") or "")[:160])
    ids: set[str] = set()
    for item in nodes_raw:
        if not isinstance(item, dict):
            raise SpecError("节点必须是对象")
        nid = str(item.get("id") or "").strip()
        if not nid or nid in ids:
            raise SpecError(f"节点 id 缺失或重复：{nid!r}")
        ids.add(nid)
        kind = str(item.get("kind") or "unknown")
        if kind not in KINDS:
            raise SpecError(f"未知节点类型 {kind!r}")
        try:
            layer = int(item.get("layer", 0))
        except (TypeError, ValueError) as exc:
            raise SpecError(f"layer 非整数：{item.get('layer')!r}") from exc
        if not 0 <= layer < MAX_LAYERS:
            raise SpecError(f"layer 越界：{layer}")
        title = str(item.get("title") or "").strip()
        if not title:
            raise SpecError(f"节点 {nid} 缺少 title")
        model.add(nid, title[:40], str(item.get("sub") or "")[:90], kind, layer)

    for edge in spec.get("edges") or []:
        if not isinstance(edge, dict):
            raise SpecError("边必须是对象")
        src, dst = str(edge.get("from") or ""), str(edge.get("to") or "")
        if src not in ids or dst not in ids:
            raise SpecError(f"边指向不存在的节点：{src!r}->{dst!r}")
        kind = str(edge.get("kind") or "identity")
        if kind not in EDGE_KINDS:
            raise SpecError(f"未知连线类型 {kind!r}")
        model.link(src, dst, str(edge.get("label") or "")[:14], kind)

    if not model.edges:
        raise SpecError("图里没有任何连线")
    return model


def spec_from_text(text: str) -> dict[str, Any] | None:
    """从模型输出里抠 ```json graph 代码块。抠不到返回 None，不抛异常。"""
    m = re.search(r"```(?:json)?\s*graph\s*\n(.*?)```", text, re.S | re.I)
    if not m:
        return None
    try:
        return json.loads(m.group(1))
    except ValueError:
        return None


def strip_spec(text: str) -> tuple[str, dict[str, Any] | None]:
    """把尾部的规格块从正文里摘掉：正文给读者，规格另存成文件。"""
    m = re.search(r"\n*```(?:json)?\s*graph\s*\n(.*?)```\s*$", text, re.S | re.I)
    if not m:
        return text, None
    try:
        spec = json.loads(m.group(1))
    except ValueError:
        return text[: m.start()].rstrip() + "\n", None
    return text[: m.start()].rstrip() + "\n", spec