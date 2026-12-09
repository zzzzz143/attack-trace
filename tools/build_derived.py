"""从 明细.csv / 网段.csv 重新生成几个"视图"文件。

分类结论只有一个来源：`公网IP_八类分类_明细.csv` + `_网段.csv`。这个脚本把它们
摊成几种便于查找的形式：

    八类分类_网段全集.txt     每类有哪些聚合网段（全量）
    八类分类_按24明细.txt     每类在哪些 /24 里，各占哪些末段
    data/八类网段/*.txt       每类一个文件，带序号
    八类分类_完整对照表.xlsx   汇总 + 每类 + /24 + 全量，一个工作簿

分类重算之后必须重跑，否则这些视图还是旧数。

用法：python tools/build_derived.py
"""
from __future__ import annotations

import collections
import csv
import io
import unicodedata
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
DATA = BASE / "data"


def width(s: str) -> int:
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in s)


def pad(s: str, n: int) -> str:
    return s + " " * max(0, n - width(s))


def read_csv(name: str) -> list[dict]:
    return list(csv.DictReader(io.StringIO(
        (DATA / name).read_bytes().decode("utf-8-sig", "replace"))))


def compress(nums: list[int]) -> str:
    """[1,2,3,7,9,10] -> '1-3,7,9-10'"""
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


def main() -> None:
    det = read_csv("公网IP_八类分类_明细.csv")
    seg = read_csv("公网IP_八类分类_网段.csv")

    names = {}
    for r in det:
        names[r["类别"]] = r["类别名称"]
    order = sorted(names, key=int)

    segs = collections.defaultdict(list)
    for r in seg:
        segs[r["类别"]].append(r)
    ips = collections.defaultdict(list)
    for r in det:
        ips[r["类别"]].append(r["IP"])

    total_ip = sum(len(ips[c]) for c in order)
    total_seg = sum(len(segs[c]) for c in order)

    # ---------- 1. 网段全集 ----------
    L = ["八类公网 IP 分类 —— 网段全集", "",
         pad("类别", 6) + pad("地址数", 9) + pad("网段数", 8) + "名称"]
    for c in order:
        L.append(pad(c, 6) + pad(str(len(ips[c])), 9) + pad(str(len(segs[c])), 8) + names[c])
    L.append(pad("", 6) + pad(str(total_ip), 9) + pad(str(total_seg), 8) + "合计")
    for c in order:
        L.append("")
        L.append("=" * 62)
        L.append(f"第 {c} 类 {names[c]}    {len(ips[c])} 个地址 / {len(segs[c])} 个网段")
        L.append("=" * 62)
        for r in segs[c]:
            n = r["聚合网段"]
            cnt = r["该网段IP数"]
            if n.endswith("/32"):
                L.append("  " + pad(n, 24) + pad(cnt, 5) + "  " + n[:-3])
            else:
                net = __import__("ipaddress").ip_network(n, strict=False)
                L.append("  " + pad(n, 24) + pad(cnt, 5) + "  "
                         + f"{net.network_address} - {net.broadcast_address}")
    (DATA / "八类分类_网段全集.txt").write_text("\n".join(L) + "\n", encoding="utf-8")

    # ---------- 2. 按 /24 明细 ----------
    L = ["各分类按 /24 明细", ""]
    xlsx_rows = []
    for c in order:
        by24 = collections.defaultdict(list)
        for ip in ips[c]:
            parts = ip.split(".")
            by24[".".join(parts[:3])].append(int(parts[3]))
        seg_in = collections.Counter()
        for r in segs[c]:
            parts = r["聚合网段"].split("/")[0].split(".")
            seg_in[".".join(parts[:3])] += 1
        L.append("=" * 78)
        L.append(f"第 {c} 类 {names[c]}")
        L.append(f"{len(ips[c])} 个地址 / {len(by24)} 个 /24")
        L.append("=" * 78)
        L.append("  " + pad("/24", 24) + pad("地址数", 8) + pad("段数", 6) + "本类占用地址（末段）")
        for p24 in sorted(by24, key=lambda x: tuple(int(v) for v in x.split("."))):
            L.append("  " + pad(p24 + ".0/24", 24) + pad(str(len(by24[p24])), 8)
                     + pad(str(seg_in[p24]), 6) + compress(by24[p24]))
            xlsx_rows.append((int(c), names[c], p24 + ".0/24", len(by24[p24]),
                              seg_in[p24], compress(by24[p24])))
        L.append("")
    (DATA / "八类分类_按24明细.txt").write_text("\n".join(L) + "\n", encoding="utf-8")

    # ---------- 3. 每类一个文件 ----------
    outdir = DATA / "八类网段"
    outdir.mkdir(exist_ok=True)
    for f in outdir.glob("*.txt"):
        f.unlink()
    import ipaddress
    for c in order:
        L = [f"第 {c} 类 {names[c]}", f"{len(ips[c])} 个地址 / {len(segs[c])} 个网段", "",
             "序号   网段                        地址数   范围"]
        for i, r in enumerate(segs[c], 1):
            n = r["聚合网段"]
            net = ipaddress.ip_network(n, strict=False)
            rng = (str(net.network_address) if n.endswith("/32")
                   else f"{net.network_address} - {net.broadcast_address}")
            L.append(pad(str(i), 6) + pad(n, 28) + pad(r["该网段IP数"], 5) + "  " + rng)
        fn = outdir / f"第{c}类_{names[c].replace('/', '·')}.txt"
        fn.write_text("\n".join(L) + "\n", encoding="utf-8")

    # ---------- 4. 完整对照表.xlsx ----------
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill

    wb = Workbook()
    ws = wb.active
    ws.title = "汇总"
    ws.append(["类别", "名称", "地址数", "网段数"])
    for c in order:
        ws.append([int(c), names[c], len(ips[c]), len(segs[c])])
    for c in order:
        s = wb.create_sheet(f"{c} {names[c]}".replace("/", "·")[:31])
        s.append(["序号", "网段", "地址数", "起始地址", "结束地址"])
        for i, r in enumerate(segs[c], 1):
            n = r["聚合网段"]
            net = ipaddress.ip_network(n, strict=False)
            s.append([i, n, int(r["该网段IP数"]), str(net.network_address), str(net.broadcast_address)])
    s = wb.create_sheet("按24明细")
    s.append(["类别", "名称", "/24", "地址数", "段数", "本类占用的地址（末段）"])
    for row in xlsx_rows:
        s.append(list(row))
    s = wb.create_sheet("全部网段")
    s.append(["类别", "名称", "网段", "地址数"])
    for c in order:
        for r in segs[c]:
            s.append([int(c), names[c], r["聚合网段"], int(r["该网段IP数"])])
    for sheet in wb.worksheets:
        for cell in sheet[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor="1F4E78")
        sheet.freeze_panes = "A2"
    wb.save(DATA / "八类分类_完整对照表.xlsx")

    print(f"网段全集 {len(det)} 地址 / {total_seg} 网段；按24明细 {len(xlsx_rows)} 行；"
          f"每类文件 {len(order)} 个；xlsx {len(wb.worksheets)} 个工作表")

    build_review_list(det)


def build_review_list(det: list[dict]) -> None:
    """把"证据和类别打架"的地址单独列出来，交人工复核。

    分类不能只看数量指标；下面两类地址的 MAC 证据和类别对不上：
      第 1 类（动态）里 MAC 只有 1 个、又只绑过 ≤1 个账号 -> 可能其实是固定地址
      第 2 类（静态）里 MAC 有 3 个以上                    -> 可能其实是动态地址
    数量很小（百来个），但每一个都可能影响追责方向，所以留成清单而不是悄悄放过。
    """
    def two_col(name: str) -> dict[str, int]:
        d: dict[str, int] = {}
        p = DATA / name
        if p.exists():
            for line in p.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    parts = line.split("\t")
                    try:
                        d[parts[0]] = int(parts[1])
                    except (ValueError, IndexError):
                        continue
        return d

    mac = two_col("_mac_counts.tsv")
    acc = two_col("_wlt_accounts.tsv")
    use = two_col("_usage.tsv")

    dyn = [r for r in det if r["类别"] == "1" and mac.get(r["IP"], 0) == 1
           and acc.get(r["IP"], 0) <= 1]
    sta = [r for r in det if r["类别"] == "2" and mac.get(r["IP"], 0) >= 3]

    L = ["待人工复核的边界地址", "",
         "下面这些地址的 MAC 证据和类别对不上。数量很小，但每一个都可能影响追责方向。",
         "", "=" * 78,
         f"一、判成第 1 类（动态），但 MAC 只有 1 个、且只绑过 ≤1 个账号 —— {len(dyn)} 个",
         "    是固定机器就应改判第 2 类；只是同一个人反复拿到同一地址，则保持第 1 类。",
         "=" * 78,
         pad("IP", 18) + pad("MAC数", 7) + pad("账号数", 8) + "窗口内会话"]
    for r in sorted(dyn, key=lambda x: -use.get(x["IP"], 0)):
        L.append(pad(r["IP"], 18) + pad(str(mac.get(r["IP"], 0)), 7)
                 + pad(str(acc.get(r["IP"], 0)), 8) + str(use.get(r["IP"], 0)))
    L += ["", "=" * 78,
          f"二、判成第 2 类（静态），但 MAC 有 3 个以上 —— {len(sta)} 个",
          "    是地址在轮换就应改判第 1 类；一台机器换了网卡或插了扩展坞，则保持第 2 类。",
          "=" * 78,
          pad("IP", 18) + pad("MAC数", 7) + pad("账号数", 8) + "窗口内会话"]
    for r in sorted(sta, key=lambda x: -mac.get(x["IP"], 0)):
        L.append(pad(r["IP"], 18) + pad(str(mac.get(r["IP"], 0)), 7)
                 + pad(str(acc.get(r["IP"], 0)), 8) + str(use.get(r["IP"], 0)))
    (DATA / "待复核清单.txt").write_text("\n".join(L) + "\n", encoding="utf-8")
    print(f"待复核 {len(dyn) + len(sta)} 个（第1类 {len(dyn)}，第2类 {len(sta)}）")


if __name__ == "__main__":
    main()