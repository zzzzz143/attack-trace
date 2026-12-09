"""生成可打印的八类分类速查表（HTML，带边框表格）。

为什么是 HTML 而不是继续用 .txt：纯文本要靠空格对齐，中英文混排一旦换字体就会
错位；HTML 交给浏览器排版，边框、表头重复、分页都由浏览器处理，打印出来最稳。

页面：A4 纵向，12mm 页边距，表头每页重复。

用法：python tools/build_print_html.py
"""
from __future__ import annotations

import collections
import csv
import html
import io
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
DATA = BASE / "data"

SHORT = {1: "动态", 2: "静态", 3: "网络设备", 4: "边界出口",
         5: "直接出口", 6: "需再转", 7: "访客池", 8: "未使用"}

DESC = {
    1: ("动态分配", "BRAS/DHCP 临时分配，过一段时间可能换人", "不能"),
    2: ("静态分配（设备/账号）", "地址固定绑给某台设备；其中 917 个是多人共用的机器", "能到设备，但共用机不能指人"),
    3: ("网络设备占用", "交换机 / AC / 防火墙自己的管理地址", "能"),
    4: ("边界出口", "真正做 NAT 转换出去的出口，背后是一群人", "不能"),
    5: ("一层产物·直接出口", "第一层 NAT 转出来的地址，转完直接上互联网", "不能"),
    6: ("一层产物·需再转", "第一层 NAT 转出来的地址，边界还要再转一次", "不能"),
    7: ("无线共用（访客 NAT）", "访客无线池，一个地址背后几十台不认证设备", "不能"),
    8: ("未观测到/保留", "地址存在（ARP 里有），窗口内无流量、无认证、无 NAT", "没有使用痕迹"),
}


def read_csv(name: str) -> list[dict]:
    return list(csv.DictReader(io.StringIO(
        (DATA / name).read_bytes().decode("utf-8-sig", "replace"))))


def compress(nums: list[int]) -> str:
    nums = sorted(set(nums))
    parts, start, prev = [], None, None
    for n in nums:
        if start is None:
            start = prev = n
        elif n == prev + 1:
            prev = n
        else:
            parts.append(f"{start}-{prev}" if prev > start else str(start))
            start = prev = n
    if start is not None:
        parts.append(f"{start}-{prev}" if prev > start else str(start))
    return ",".join(parts)


def key24(p: str) -> tuple[int, int, int]:
    a, b, c = p.split(".")
    return int(a), int(b), int(c)


def main() -> None:
    det = read_csv("公网IP_八类分类_明细.csv")

    totals = collections.Counter(int(r["类别"]) for r in det)
    by24: dict[str, dict[str, list[int]]] = collections.defaultdict(
        lambda: collections.defaultdict(list))
    for r in det:
        cls, last = r["IP"].rsplit(".", 1)
        by24[cls][int(r["类别"])].append(int(last))

    def esc(s: str) -> str:
        return html.escape(str(s))

    # ---------- 第三部分：按 /24 查表 ----------
    rows = []
    for p24 in sorted(by24, key=key24):
        clsmap = by24[p24]
        total = sum(len(v) for v in clsmap.values())
        order = sorted(clsmap, key=lambda c: -len(clsmap[c]))
        top = order[0]
        pct = 100 * len(clsmap[top]) // total
        if len(order) == 1:
            rest = '<span class="only">—</span>'
        else:
            bits = []
            for c in order[1:]:
                bits.append(f'<span class="c{c}">{c} {SHORT[c]}</span> '
                            f'<span class="oct">{compress(clsmap[c])}</span>')
            rest = "<br>".join(bits)
        rows.append(
            f"<tr><td class='ip'>{esc(p24)}.0/24</td><td class='n'>{total}</td>"
            f"<td class='n'><span class='c{top}'>{top}</span></td>"
            f"<td class='nm'>{esc(SHORT[top])}</td><td class='n'>{pct}%</td>"
            f"<td class='ex'>{rest}</td></tr>")
    table3 = "\n".join(rows)

    # ---------- 第二部分：每类的 /24 ----------
    sec2 = []
    for cls in sorted(SHORT):
        segs = sorted({k for k, v in by24.items() if cls in v}, key=key24)
        groups, cur = [], [segs[0]] if segs else []
        for prev, nxt in zip(segs, segs[1:]):
            a, b = key24(prev), key24(nxt)
            if a[:2] == b[:2] and b[2] == a[2] + 1:
                cur.append(nxt)
            else:
                groups.append(cur)
                cur = [nxt]
        if cur:
            groups.append(cur)
        items = []
        for g in groups:
            if len(g) == 1:
                items.append(f"{g[0]}.0/24")
            else:
                items.append(f"{g[0]}.0/24 ~ {g[-1]}.0/24")
        n24 = len(segs)
        sec2.append(
            f"<tr><td class='n'><span class='c{cls}'>{cls}</span></td>"
            f"<td>{esc(DESC[cls][0])}</td><td class='n'>{n24}</td>"
            f"<td class='oct'>{esc('、'.join(items))}</td></tr>")
    table2 = "\n".join(sec2)

    # ---------- 第一部分：八类的含义 ----------
    table1 = "\n".join(
        f"<tr><td class='n'><span class='c{c}'>{c}</span></td><td>{esc(DESC[c][0])}</td>"
        f"<td class='n'>{totals[c]:,}</td><td>{esc(DESC[c][2])}</td>"
        f"<td>{esc(DESC[c][1])}</td></tr>"
        for c in sorted(DESC))

    html_text = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>校园网公网地址八类分类速查表</title>
<style>
  @page {{ size: A4 portrait; margin: 12mm 10mm; }}
  * {{ box-sizing: border-box; }}
  body {{ font-family: "Segoe UI", "Microsoft YaHei", sans-serif; font-size: 9.5pt;
         color: #111; margin: 0; }}
  h1 {{ font-size: 15pt; margin: 0 0 2mm; letter-spacing: .5px; }}
  .meta {{ font-size: 8.5pt; color: #444; margin-bottom: 4mm; }}
  .meta b {{ color: #111; }}
  h2 {{ font-size: 11pt; margin: 6mm 0 2mm; padding-bottom: 1mm;
        border-bottom: 1.2pt solid #1F4E78; page-break-after: avoid; }}
  h2 span {{ font-size: 8.5pt; font-weight: normal; color: #666; margin-left: 3mm; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 8.6pt; }}
  th, td {{ border: .5pt solid #9aa5b1; padding: 1.1mm 1.4mm; vertical-align: top; }}
  th {{ background: #1F4E78; color: #fff; font-weight: 600; text-align: left;
        font-size: 8.4pt; }}
  thead {{ display: table-header-group; }}
  tr {{ page-break-inside: avoid; }}
  td.n, th.n {{ text-align: right; white-space: nowrap; }}
  td.ip {{ font-family: Consolas, monospace; white-space: nowrap; }}
  td.nm {{ white-space: nowrap; }}
  td.oct {{ font-family: Consolas, monospace; font-size: 8pt; }}
  td.ex {{ font-size: 8pt; }}
  .only {{ color: #999; }}
  .c1 {{ color: #8a5a00; }} .c2 {{ color: #14532d; }} .c3 {{ color: #6b21a8; }}
  .c4 {{ color: #b91c1c; }} .c5 {{ color: #c2410c; }} .c6 {{ color: #a16207; }}
  .c7 {{ color: #1d4ed8; }} .c8 {{ color: #4b5563; }}
  .c1, .c2, .c3, .c4, .c5, .c6, .c7, .c8 {{ font-weight: 700; }}
  .tips {{ margin-top: 2mm; }}
  .tips li {{ margin-bottom: 1.6mm; line-height: 1.45; }}
  .tips ol {{ padding-left: 6mm; margin: 0; }}
  .note {{ font-size: 8pt; color: #555; margin: 0 0 2mm; }}
</style>
</head>
<body>

<h1>校园网公网地址 · 八类分类速查表</h1>
<div class="meta">
  数据窗口 <b>2026-11-02 ~ 2026-11-08（7 天）</b> ·
  证据 <b>NetFlow / NAT 转换 / 802.1x 认证 / ARP</b> ·
  覆盖 <b>{len(det):,}</b> 个地址、<b>{len(by24)}</b> 个 /24<br>
  用法：拿到一个公网地址只取前三段（202.38.64.113 → 202.38.64.0/24），翻到第三部分查这一行。
</div>

<h2>一、八类的含义</h2>
<table>
  <thead><tr><th class="n">类</th><th>名称</th><th class="n">地址数</th>
    <th>能否指到人</th><th>判断依据</th></tr></thead>
  <tbody>
{table1}
  </tbody>
</table>

<h2>二、每一类落在哪些 /24 <span>连续的同段已合并；这里只说明"该类在此出现过"</span></h2>
<table>
  <thead><tr><th class="n">类</th><th>名称</th><th class="n">/24 数</th><th>网段</th></tr></thead>
  <tbody>
{table2}
  </tbody>
</table>

<h2>三、按 /24 查表 <span>共 {len(by24)} 个 /24；"其余"列是该段内不属于主类的地址（末段号）</span></h2>
<p class="note">例：202.38.64.113 查 202.38.64.0/24，主类为第 2 类（83%），
但 .113 落在"8 未使用"的 100-104、108、110、113 里，所以它实际是第 8 类。</p>
<table>
  <thead><tr><th>/24</th><th class="n">地址数</th><th class="n">主类</th>
    <th>名称</th><th class="n">占比</th><th>其余类别（末段）</th></tr></thead>
  <tbody>
{table3}
  </tbody>
</table>

<h2>四、判读时容易踩的四个坑</h2>
<div class="tips">
<ol>
  <li><b>第 8 类只代表"这个窗口没动静"</b>，不代表机器不存在。ARP 表里能查到它，
      只是没有流量、没有认证、没有 NAT 转换。长期关机、偶尔才开机的机器也会落进这一类。</li>
  <li><b>第 2 类里判据写着"共用设备"的（917 个），地址代表一台机器，不代表某个人。</b>
      例如 222.195.91.152：MAC 一个月没变、端口固定，但 16 个账号轮流登录。
      拿这类地址去找人一定指错，只能按 MAC / 端口定机。</li>
  <li><b>第 4/5/6 类是出口或 NAT 中间产物</b>，一个地址背后是一群人。
      看到这类地址不能当成一台主机去定位，必须带端口再去查转换记录。</li>
  <li><b>第 1 类（动态）和第 2 类（静态）在同一个 /24 里往往交错</b>，
      光看 /24 判断不了具体某台机器，要精确到地址还是得查明细表。</li>
</ol>
</div>

</body>
</html>
"""
    out = DATA / "八类分类_速查表.html"
    out.write_text(html_text, encoding="utf-8")
    print(f"{out}  {len(html_text):,} 字符，{len(by24)} 个 /24，{len(det)} 个地址")


if __name__ == "__main__":
    main()