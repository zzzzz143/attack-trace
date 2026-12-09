# -*- coding: utf-8 -*-
"""语言试验：3 页，验证「不像人机」的三条路子。

1) 断言页：一页只放一句话，字号拉到 148px
2) 证据页：截图占主导，右侧三条手写感批注
3) 数据页：不用表格，用一个比例条 + 一个大数字
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "design-demos"))

from deck_lib import I, P, Slide, new_deck, rgb
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Pt

YAHEI = "微软雅黑"
MONO = "Consolas"

BG = rgb("FBFAF8")      # 近白，略暖
INK = rgb("141414")     # 不用纯黑
GRAY = rgb("6E6A65")    # 暖灰
LINE = rgb("D8D4CE")
RED = rgb("B3392F")     # 朱红，全篇只此一色


def strike(run):
    """给一段文字加删除线：表示「这个答案是错的」。"""
    run._r.get_or_add_rPr().set("strike", "sngStrike")


def s_assert(prs):
    s = Slide(prs, BG)
    s.text(120, 108, 700, 30, [("01", dict(font=MONO, size=19, color=GRAY)),
                               ("　试错过程", dict(font=YAHEI, size=19, color=GRAY))])
    s.text(120, 300, 1600, 200, [("我错了", dict(font=YAHEI, size=148, bold=True, color=INK)),
                                 ("三次", dict(font=YAHEI, size=148, bold=True, color=RED))])
    s.text(126, 512, 1300, 80, [("每一次都是以为懂了，然后被数据打脸。",
                                 dict(font=YAHEI, size=30, color=GRAY))])
    # 右侧三条，细线分隔，字号小，故意不对称
    x, y = 1330, 300
    for i, (num, txt) in enumerate([("01", "以为 NAT 一层就够"), ("02", "以为所有地址都过 NAT"),
                                    ("03", "以为公网 IP 就是一台机器")]):
        s.rule(x, y, 470, 1, LINE)
        s.text(x, y + 14, 60, 26, [(num, dict(font=MONO, size=17, color=RED))])
        s.text(x + 70, y + 10, 400, 30, [(txt, dict(font=YAHEI, size=20, color=INK))])
        y += 78
    s.text(1790, 1006, 40, 24, [("02", dict(font=MONO, size=14, color=rgb("B5B0A9")))],
           align=PP_ALIGN.RIGHT)
    return "断言页"


def s_evidence(prs):
    s = Slide(prs, BG)
    s.text(120, 96, 900, 30, [("第一次打脸", dict(font=YAHEI, size=19, color=GRAY))])
    s.text(120, 140, 1200, 120, [
        [("查是查到了，", dict(font=YAHEI, size=46, bold=True, color=INK))],
        [("换出来的地址", dict(font=YAHEI, size=46, bold=True, color=INK)),
         ("用不了", dict(font=YAHEI, size=46, bold=True, color=RED)),
         ("。", dict(font=YAHEI, size=46, bold=True, color=INK))],
    ], line=1.28)
    # 证据框
    s.rect(120, 360, 1060, 500, fill=rgb("F2F0EC"), line=LINE, line_w=1)
    s.text(120, 600, 1060, 60, [("此处放：images/p03_report.png", dict(font=MONO, size=18, color=rgb("B5B0A9")))],
           align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)
    s.text(120, 872, 1060, 30, [("↑ 报告里换出来的源地址，还是 222.195.81.x",
                                 dict(font=MONO, size=16, color=GRAY))])
    # 右侧批注
    x, y = 1260, 366
    notes = [
        ("①", "不是内网段", "222.195.81.x、211.86.159.x 都是公网"),
        ("②", "认证库查不到", "真正的内网地址，不可能没有账号"),
        ("③", "所以没走完", "这不是终点，只是中间的一站"),
    ]
    for mark, head, body in notes:
        s.text(x, y, 44, 30, [(mark, dict(font=YAHEI, size=19, bold=True, color=RED))])
        s.text(x + 46, y - 4, 500, 30, [(head, dict(font=YAHEI, size=21, bold=True, color=INK))])
        s.text(x + 46, y + 30, 480, 60, [(body, dict(font=YAHEI, size=18, color=GRAY))], line=1.55)
        y += 128
    s.text(1790, 1006, 40, 24, [("04", dict(font=MONO, size=14, color=rgb("B5B0A9")))],
           align=PP_ALIGN.RIGHT)
    return "证据页"


def s_number(prs):
    s = Slide(prs, BG)
    s.text(120, 96, 900, 30, [("做到什么程度", dict(font=YAHEI, size=19, color=GRAY))])
    s.text(96, 150, 900, 300, [("52", dict(font=MONO, size=230, bold=True, color=INK)),
                               ("%", dict(font=MONO, size=110, bold=True, color=RED))])
    s.text(124, 452, 760, 90, [[("入向报告里，没追到人的比例。",
                                  dict(font=YAHEI, size=28, color=INK))]])
    s.text(124, 520, 800, 90, [("不是「没查」，是查了但证据不足——",
                                 dict(font=YAHEI, size=20, color=GRAY))], line=1.7)

    # 比例条
    bx, by, bw, bh = 124, 640, 1040, 26
    s.rect(bx, by, bw, bh, fill=rgb("E4E0DA"))
    s.rect(bx, by, bw * 0.48, bh, fill=INK)
    s.text(bx, by + 40, 300, 30, [("325", dict(font=MONO, size=22, bold=True, color=INK))])
    s.text(bx, by + 72, 420, 30, [("追到账号", dict(font=YAHEI, size=18, color=GRAY))])
    s.text(bx + bw * 0.48 - 20, by + 40, 320, 30, [("357", dict(font=MONO, size=22, bold=True, color=RED))])
    s.text(bx + bw * 0.48 - 20, by + 40 + 32, 420, 30, [("未归属", dict(font=YAHEI, size=18, color=GRAY))])

    # 右侧：三种原因的极简列表（不用表格）
    x = 1300
    s.rule(x, 300, 500, 1, INK)
    for i, (k, v) in enumerate([("共用出口", "几千人一个地址"), ("无账号资产", "服务器、摄像头"),
                                ("采集缺口", "网段未纳管")]):
        s.text(x, 316 + i * 92, 200, 30, [(k, dict(font=YAHEI, size=22, bold=True, color=INK))])
        s.text(x, 352 + i * 92, 500, 30, [(v, dict(font=YAHEI, size=18, color=GRAY))])
    s.text(1790, 1006, 40, 24, [("14", dict(font=MONO, size=14, color=rgb("B5B0A9")))],
           align=PP_ALIGN.RIGHT)
    return "数据页"


def main():
    prs = new_deck()
    for fn in (s_assert, s_evidence, s_number):
        fn(prs)
    out = "_语言试验.pptx"
    prs.save(out)
    print(out, len(prs.slides))


if __name__ == "__main__":
    main()