"""措辞与段级先验的回归：确认报告不再把「没有 NAT 映射」推成「它是服务器」。

背景：202.38.81.129 的 exhausted 报告曾写「该地址确认不是 NAT 出口，是直连的
服务器/设备资产」。这句话推不出来——固定 IP 终端同样不经过 NAT。八类清单里
根本没有收录这个地址，同 /24 的 16 个已判地址全是第 2 类，只能给段级先验。

本测试只查两件事：
  1. 结论不能被凭空拔高（not_nat 不许出现"服务器/设备资产"这类断言）；
  2. 清单没收录时，段级先验的算法和阈值确实生效（够样本才推断、样本不足不推断）。
"""
from __future__ import annotations

import io
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import utils  # noqa: E402

if hasattr(sys.stdout, "buffer"):
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

FAILED = 0


def check(name: str, ok: bool, detail: str = "") -> None:
    global FAILED
    if ok:
        print(f"[OK] {name}")
    else:
        FAILED += 1
        print(f"[×] {name}  {detail}")


def main() -> int:
    # 1) 清单没收录的地址：只能给先验，不能当成"已判"
    p = utils.ip_prior("202.38.81.129")
    check("202.38.81.129 不在清单里", p["in_table"] is False and p["class_no"] == 0,
          f"in_table={p['in_table']} class_no={p['class_no']}")
    check("202.38.81.129 同段先验 = 第 2 类", p["prior_no"] == 2, f"prior_no={p['prior_no']}")
    check("202.38.81.129 先验样本 = 16（第 8 类不计入）", p["net24_sample"] == 16,
          f"sample={p['net24_sample']} dist={p['net24_dist']}")
    check("202.38.81.129 先验标记为'够样本'", p["enough"] is True)

    # 2) 清单收录的地址：直接给结论，不依赖先验
    q = utils.ip_prior("222.195.91.152")
    check("222.195.91.152 在清单里且为第 2 类",
          q["in_table"] is True and q["class_no"] == 2 and q["evidence"] != "",
          f"class_no={q['class_no']} evidence={q['evidence'][:20]}")

    # 3) 样本不足：不许推断
    r = utils.ip_prior("114.214.164.11")
    check("114.214.164.11 同段无已判 → 不推断", r["enough"] is False and r["prior_no"] == 0,
          f"sample={r['net24_sample']} prior_no={r['prior_no']}")

    # 4) not_nat 的措辞不许再断言实体类型
    import main_orchestrator as M  # noqa: E402
    reason = M.REASONS["not_nat"]
    for bad in ("服务器", "设备资产", "就是服务器"):
        check(f"not_nat 不含「{bad}」", bad not in reason, reason)
    check("not_nat 说清了判不了什么", "判不了" in reason, reason)

    # 5) 模板层面：分类核对必须存在，且旧断言已删除
    src = Path("main_orchestrator.py").read_text(encoding="utf-8")
    check("报告有「分类核对」一节", "分类核对（八类清单）" in src)
    check("模板里不再有「服务器/设备资产」", "服务器/设备资产" not in src)
    check("模板里不再有「独立公网服务器」", "独立公网服务器" not in src)

    # 6) 漏判清单的口径自洽：清单里的地址确实不在终版表里
    unjudged = utils.unjudged_addresses()
    classes = utils.ip_classes()
    check("漏判地址一个都不在清单里", all(ip not in classes for ip in unjudged),
          "有地址同时出现在两份数据里")
    check("漏判地址都属校内网段",
          all(utils.campus_scope(ip) in ("owned", "inferred", "nat_egress", "guest_nat")
              for ip in unjudged))
    check("漏判清单非空且含 202.38.81.129", "202.38.81.129" in unjudged, f"共 {len(unjudged)} 个")

    print(f"\n{'全部通过' if not FAILED else f'{FAILED} 项失败'}")
    return 1 if FAILED else 0


if __name__ == "__main__":
    raise SystemExit(main())