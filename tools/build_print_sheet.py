# -*- coding: utf-8 -*-
"""生成可打印的八类分类速查件 data/八类分类_打印速查表.txt（/24 粒度）。

为什么是 /24：29,444 个地址按 /32 排纸面上没法用；按 /24 排只有 205 行，
拿到任意公网地址取前三段就能查到这一段大致是什么成分。同一 /24 里混用多种
类别时就地展开成"主类 + 例外末段"，不用翻到别处。

排版按显示宽度算（中文占两格），控制在 90 列以内，A4 纵向 9pt 等宽字体正好。

用法：python tools/build_print_sheet.py
"""
import collections
import csv
import io
from pathlib import Path
import unicodedata

BASE = Path(__file__).resolve().parent.parent
DATA = BASE / "data"
rows = list(csv.DictReader(io.StringIO(
    (DATA / "公网IP_八类分类_明细.csv").read_bytes().decode("utf-8-sig", "replace"))))

NAMES = {}
for r in rows:
    NAMES[int(r["类别"])] = r["类别名称"]

by24 = collections.defaultdict(lambda: collections.defaultdict(list))
for r in rows:
    p24 = ".".join(r["IP"].split(".")[:3])
    by24[p24][int(r["类别"])].append(int(r["IP"].split(".")[3]))

totals = collections.Counter(int(r["类别"]) for r in rows)


def width(s):
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in s)


def pad(s, w):
    s = str(s)
    return s + " " * max(0, w - width(s))


def key24(p24):
    return tuple(int(x) for x in p24.split("."))


def render(octs):
    v = sorted(octs)
    out, i = [], 0
    while i < len(v):
        j = i
        while j + 1 < len(v) and v[j + 1] == v[j] + 1:
            j += 1
        out.append(f"{v[i]}" if i == j else f"{v[i]}-{v[j]}")
        i = j + 1
    return ",".join(out)


W = 90
L = []
bar = "=" * W
thin = "-" * W
L += [bar, pad("USTC 校园网公网地址 · 八类分类速查表（/24 粒度）", W).rstrip(), bar, ""]
L.append("数据窗口  2026-11-02 ~ 2026-11-08（7 天；NetFlow / NAT 转换 / 802.1x 认证 / ARP）")
L.append(f"覆盖地址  {len(rows):,} 个，分布在 {len(by24)} 个 /24 网段里")
L.append("")
L.append("用法：拿到一个公网地址，只取前三段（202.38.64.113 → 202.38.64.0/24），")
L.append("      翻到第三部分找到这一行，就知道这个 /24 大致是什么成分。")
L.append("")
L += [thin, "一、八类的含义", thin, ""]
defs = [
    (1, "动态分配", "BRAS/DHCP 临时分配，过一段时间可能换人。地址指不到具体人，要配认证日志。"),
    (2, "静态分配", "地址固定绑给某个设备或账号（服务器、哑终端、办公机）。身份单位是设备。"),
    (2, "", "其中一部分是多人共用的固定机器：地址代表那台机器，不代表某个人。"),
    (3, "网络设备占用", "交换机 / AC / 防火墙等纳管网元自己在用的管理地址。"),
    (4, "边界出口", "真正做 NAT 转换出去的出口，背后是一群人，绝不能当成一台主机。"),
    (5, "一层产物·直接出口", "第一层 NAT 转出来的地址，转完直接上互联网。"),
    (6, "一层产物·需再转", "第一层 NAT 转出来的地址，边界设备还要再转一次（两层 NAT 的中间池）。"),
    (7, "无线共用", "访客无线池，一个公网地址背后几十台不认证设备，本质是再一层 NAT。"),
    (8, "未观测到/保留", "地址存在（ARP 表里有），但窗口内没有任何使用：无流量、无认证、无 NAT 转换。"),
    (8, "", "其中 24 个是配成出口池但一次都没启用的。"),
]
for i, (k, name, desc) in enumerate(defs):
    if name:
        L.append(f"{k}. {name}（{totals[k]:,} 个）")
    L.append(f"   {desc}")
    nxt = defs[i + 1] if i + 1 < len(defs) else None
    if nxt is None or nxt[1]:
        L.append("")
DESC = {}
for k, _n, desc in defs:
    DESC[k] = DESC.get(k, "") + desc
L.append("优先级：出口类 > 一层产物 > 访客池 > 网络设备 > 静态 > 动态。命中高优先级就不再往下落。")
L.append("")

L += [thin, "二、每一类落在哪些 /24（连续的同段已合并）", thin, ""]
L.append("注意：这里是「该类在这个 /24 中出现过」，不是「整个 /24 都属于该类」。")
L.append("      同一个 /24 常被多种类别共享，具体成分看第三部分。")
L.append("")
for cls in sorted(NAMES):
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
    L.append(f"■ 第 {cls} 类 {NAMES[cls]} —— {totals[cls]:,} 个地址，占 {len(segs)} 个 /24")
    line = "   "
    for g in groups:
        token = (g[0] if len(g) == 1 else f"{g[0]}~{g[-1]}") + ".0/24"
        token = token.replace(".0/24~", "~") if len(g) > 1 else token
        if len(g) > 1:
            token = f"{g[0]}.0/24 ~ {g[-1]}.0/24"
        if width(line) + width(token) + 2 > W:
            L.append(line.rstrip())
            line = "   "
        line += token + "  "
    L.append(line.rstrip())
    L.append("")

L += [thin, "三、按 /24 查表（按地址顺序排列，共 %d 个）" % len(by24), thin, ""]
L.append(pad("  /24", 22) + pad("地址数", 7) + pad("主类", 18) + "例外（该 /24 里不属于主类的末段）")
L.append("-" * W)

SHORT = {1: "动态", 2: "静态", 3: "网络设备", 4: "边界出口", 5: "直接出口",
         6: "需再转", 7: "访客池", 8: "未使用"}


def emit(prefix, txt):
    """把逗号分隔的末段列表按宽度折行。"""
    avail = W - width(prefix)
    line = ""
    for tk in txt.split(","):
        cand = tk if not line else line + "," + tk
        if width(cand) > avail and line:
            L.append(prefix + line)
            prefix = " " * width(prefix)
            line = tk
        else:
            line = cand
    if line:
        L.append(prefix + line)


mixed_blocks = []
prev16 = None
for p24 in sorted(by24, key=key24):
    p16 = ".".join(p24.split(".")[:2])
    if prev16 is not None and p16 != prev16:
        L.append("")
    prev16 = p16
    clsmap = by24[p24]
    total = sum(len(v) for v in clsmap.values())
    order = sorted(clsmap, key=lambda c: -len(clsmap[c]))
    top = order[0]
    top_n = len(clsmap[top])
    rest = [(c, len(clsmap[c])) for c in order[1:]]
    pct = 100 * top_n // total

    head = (pad(f"  {p24}.0/24", 22) + pad(total, 7)
            + pad(f"{top} {SHORT[top]} {pct}%", 18))
    if not rest:
        L.append(head.rstrip())
        continue
    text = "  ".join(f"{c}:{render(clsmap[c])}" for c, _ in rest)
    if width(head) + width(text) <= W:
        L.append(head + text)
    else:
        L.append(head.rstrip())
        for c, _ in rest:
            emit(f"      {c} {SHORT[c]}  ", render(clsmap[c]))

L.append("")
L += [thin, "四、判读时容易踩的四个坑", thin, ""]
L.append("1) 第 8 类只代表「这个窗口没动静」，不代表机器不存在。ARP 表里能查到它，只是没有流量、")
L.append("   没有认证、没有 NAT 转换。长期关机、偶尔才开机的机器也会落进这一类。")
L.append("2) 第 2 类里判据写着「共用设备：N 个账号轮流登录」的，地址代表一台机器，不代表某个人。")
L.append("   这类地址（如 222.195.91.152，16 个账号轮流用）拿去找人一定指错，只能按 MAC/端口定机。")
L.append("3) 第 4/5/6 类是出口或 NAT 中间产物，一个地址背后是一群人。看到这类地址不能当成一台")
L.append("   主机去定位，必须带端口再去查转换记录。")
L.append("4) 第 1 类（动态）和第 2 类（静态）在同一个 /24 里往往交错，光看 /24 判断不了具体")
L.append("   某台机器，要精确到地址还是得查明细表。")
L.append("")
L.append(bar)

text = "\n".join(L) + "\n"
out = DATA / "八类分类_打印速查表.txt"
out.write_text(text, encoding="utf-8")
print(f"{out}  {len(L)} 行  {len(text)} 字符  ~{len(L)//58+1} 页")
print("最长行宽:", max(width(x) for x in L))

