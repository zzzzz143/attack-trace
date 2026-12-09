"""列出「建表时看到过、但八类清单没收录」的校内地址。

口径（与 utils.unjudged_addresses 一致）：
  1. 出现在 data/_usage.tsv（ip_type_audit.py 建表的地址全集，含当日流量字节）；
  2. 不在 data/公网IP_八类分类_明细.csv（终版清单，29,444 条）；
  3. campus_scope(ip) 属 owned / inferred / nat_egress / guest_nat，即系统认作校内。

为什么要单独立这份清单：这些地址在清单里查不到，报告就判不出它是设备还是账号，
读者会以为"没查到"是查询失败。实际是清单漏判——202.38.81.129 就是这样：
/24 里 16 个已判地址全是第 2 类静态分配，唯独它不在表里。

注意与「网段表未覆盖」区分：另有约 1,581 个地址连 campus_scope 都返回 None
（不在 config.CAMPUS_*_CIDRS 里），它们的问题是"是不是校内"都没定，
要复核网段表，不属本清单。

用法：
    python tools/list_unjudged.py          # 重算并覆盖 data/未判定_已观测.txt
"""
from __future__ import annotations

import io
import sys
import time
import unicodedata
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import utils  # noqa: E402

if hasattr(sys.stdout, "buffer"):
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

OUT = Path("data/未判定_已观测.txt")
CAMPUS = ("owned", "inferred", "nat_egress", "guest_nat")


def width(text: str) -> int:
    """终端显示宽度：中文按 2 格算。"""
    return sum(2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1 for ch in text)


def pad(text: str, size: int, align: str = "<") -> str:
    gap = max(0, size - width(text))
    if align == ">":
        return " " * gap + text
    if align == "^":
        left = gap // 2
        return " " * left + text + " " * (gap - left)
    return text + " " * gap


def usage_bytes() -> dict[str, int]:
    path = Path("data/_usage.tsv")
    out: dict[str, int] = {}
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split("\t")
        if len(parts) >= 2 and parts[0].strip():
            try:
                out[parts[0].strip()] = int(parts[1])
            except ValueError:
                continue
    return out


def main() -> int:
    traffic = usage_bytes()
    campus_total = sum(1 for ip in traffic if utils.campus_scope(ip) in CAMPUS)
    unscoped = sum(1 for ip in traffic if utils.campus_scope(ip) is None)
    ips = utils.unjudged_addresses()
    rows = []
    for ip in ips:
        prior = utils.ip_prior(ip)
        rows.append((ip, traffic.get(ip, 0), prior))
    # 按 /24 聚在一起：一个 /24 通常一台接入交换机，施工时按段走
    rows.sort(key=lambda r: (r[0].rsplit(".", 1)[0], int(r[0].rsplit(".", 1)[1])))

    by24: dict[str, int] = {}
    for ip, _b, _p in rows:
        by24[ip.rsplit(".", 1)[0] + ".0/24"] = by24.get(ip.rsplit(".", 1)[0] + ".0/24", 0) + 1

    L: list[str] = []
    L.append("八类清单「已观测但未判定」地址清单")
    L.append("=" * 96)
    L.append(f"生成时间：{time.strftime('%Y-%m-%d %H:%M:%S')}    重算：python tools/list_unjudged.py")
    L.append("")
    L.append(f"总数：{len(rows)} 个地址，分布在 {len(by24)} 个 /24；")
    L.append(f"      占 usage 里校内地址（{campus_total} 个）的 "
             f"{len(rows) / max(1, campus_total) * 100:.1f}%。")
    L.append("")
    L.append("口径：① 出现在 data/_usage.tsv（建表时的地址全集）")
    L.append("      ② 不在 data/公网IP_八类分类_明细.csv（终版清单）")
    L.append("      ③ campus_scope 为 owned / inferred / nat_egress / guest_nat")
    L.append("含义：不是「未观测到」，是「看到过但判不出类型」——清单漏判。")
    L.append("用途：① 补采集的施工单（按缺哪一路去催数据）")
    L.append("      ② 表覆盖率的度量（这个数涨了，说明建表在退步）")
    L.append("")
    L.append("段级先验：同 /24 已判地址（第 1~7 类，第 8 类「未观测到」是占位不计入）")
    L.append("          ≥ 8 个、且单一类别占比 ≥ 80% 时给出；只作排查方向，不是结论。")
    L.append("")
    L.append(f"⚠ 另一个缺口不在本清单内：usage 里还有 {unscoped} 个地址连 campus_scope 都是 None")
    L.append("  （不在 config.CAMPUS_OWNED_CIDRS / CAMPUS_INFERRED_CIDRS 里），")
    L.append("  它们的问题是「是不是校内」本身没定，要先复核网段表。")
    L.append("=" * 96)
    L.append("")

    head = (f"{pad('#', 5, '>')}  {pad('地址', 16)}  {pad('流量GB', 8, '>')}  "
            f"{pad('同段已判', 8, '>')}  {pad('段级先验', 20)}  同段构成")
    L.append(head)
    L.append("-" * 96)
    last24 = ""
    for i, (ip, nbytes, prior) in enumerate(rows, 1):
        net24 = ip.rsplit(".", 1)[0] + ".0/24"
        if net24 != last24:
            L.append(f"── {net24} " + "─" * max(0, 92 - width(net24)))
            last24 = net24
        dist = "、".join(f"第{k}类×{v}" for k, v in sorted(prior["net24_dist"].items())) or "—"
        if prior["enough"]:
            prior_txt = f"第{prior['prior_no']}类 {prior['prior_ratio']:.0%}（推断）"
        elif prior["net24_sample"]:
            prior_txt = "样本不足"
        else:
            prior_txt = "同段无已判"
        L.append(f"{pad(str(i), 5, '>')}  {pad(ip, 16)}  {pad(f'{nbytes / 1024 ** 3:.2f}', 8, '>')}  "
                 f"{pad(str(prior['net24_sample']), 8, '>')}  {pad(prior_txt, 20)}  {dist}")

    L.append("")
    L.append("按 /24 汇总（全量）")
    L.append("-" * 96)
    for key, n in sorted(by24.items()):
        L.append(f"  {pad(key, 20)} {pad(str(n), 5, '>')} 个")

    OUT.write_text("\n".join(L) + "\n", encoding="utf-8")
    print(f"[OK] {OUT} 写入 {len(rows)} 条 / {len(by24)} 个 /24"
          f"（usage 校内地址 {campus_total} 个，另有 {unscoped} 个网段表未覆盖）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())