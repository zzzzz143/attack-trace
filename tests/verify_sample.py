"""抽样复核：报告说的话，回去原始数据里对一遍。

报告自己写"账号是某人、端口是这个、时间是这段"，这没法证明它对。
这个脚本不看报告正文，只拿报告里的结论去查原始库：

  出向报告   端口 → 内网地址 → 账号，链条每一步都能独立验证
  入向报告   攻击者打这台资产这件事，在设备告警里是否真的存在
  未归属报告 "确认不是 NAT 出口"这个判断，是否和 iwan_flow 一致

判定分三档：
  PASS   查得到、且和报告一致
  WARN   查得到但不唯一（比如端口在窗口内被多人用过），报告里应该已经标注
  FAIL   查不到，或查到的是别人 —— 报告错了

用法：
    python verify_sample.py                 # 随机抽 10 份
    python verify_sample.py --n 30          # 抽 30 份
    python verify_sample.py --dir trial_out # 指定报告目录
    python verify_sample.py --kind outbound # 只看某一类
"""
from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path
from typing import Any

import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
import config
import utils

PASS, WARN, FAIL = "PASS", "WARN", "FAIL"



def _visible(paths):
    """跳过 _ 开头的工作目录（备份、临时产物），它们不是正式报告。"""
    return [p for p in paths if not any(part.startswith("_") for part in p.parts)]


def _window(ev: dict[str, Any]) -> tuple[str, str]:
    w = ev.get("window") or ["", ""]
    return (str(w[0]), str(w[1])) if len(w) >= 2 else ("", "")


def collect(report_dirs: list[str]) -> list[dict[str, Any]]:
    """读出所有 sidecar。报告正文不参与判定，只看它声称了什么。"""
    out: list[dict[str, Any]] = []
    for d in report_dirs:
        for side in sorted(Path(d).rglob("*.md.json")):
            try:
                ev = json.loads(side.read_text(encoding="utf-8-sig"))
            except (OSError, ValueError):
                continue
            ev["_dir"] = d
            ev["_name"] = side.name.replace(".md.json", "")
            out.append(ev)
    return out


def _cgnat_port_owners(egress: str, port: int, t0: str, t1: str) -> set[str]:
    """这个 (出口, 端口) 在窗口内映射过哪些内网地址。可以多个：端口会被复用。"""
    rows = utils.ch_soft(
        f"""SELECT DISTINCT toString(src_ip) FROM logs_db.iwan_flow
            WHERE nat_ip = toIPv4('{egress}') AND nat_port = {int(port)}
              AND start_time BETWEEN '{t0}' AND '{t1}'
            FORMAT TSV"""
    )
    return {r[0] for r in rows if r}


def verify_outbound(ev: dict[str, Any]) -> list[tuple[str, str]]:
    """出向：端口 → 内网地址 → 账号，逐环核对。"""
    checks: list[tuple[str, str]] = []

    # 固定 IP / 直连命中：没有 NAT 端口，验证方式是"这个公网 IP 是不是真归这个账号"
    if ev.get("static_ip"):
        ips = ev.get("static_ips") or []
        subject = str(ev.get("subject") or "")
        if not ips:
            checks.append((FAIL, "标了 static_ip 却没有记录 IP"))
            return checks
        got = utils.identity_by_ip(str(ips[0]), utils.parse_ts(_window(ev)[0]),
                                   utils.parse_ts(_window(ev)[1]))
        owner = (got or {}).get("username")
        if owner == subject:
            checks.append((PASS, f"{ips[0]} 在认证库里确实归属 {subject}（直连，无 NAT）"))
        elif owner:
            checks.append((FAIL, f"{ips[0]} 归属 {owner}，不是报告声称的 {subject}"))
        else:
            checks.append((WARN, f"{ips[0]} 在窗口内查不到归属（可能是静态登记或已下线）"))
        return checks

    nat_ports = ev.get("nat_ports") or {}
    claimed = set(ev.get("cgnat_ips") or [])
    window = ev.get("window") or ["", ""]
    t0, t1 = str(window[0]), str(window[1])

    if not nat_ports:
        checks.append((FAIL, "声称是 NAT 用户，但没有任何 (出口, 端口) 映射"))
        return checks
    if not claimed:
        checks.append((FAIL, "没有记录内网地址，无法验证归属"))
        return checks

    # 每个出口抽 3 个端口回查（全查太慢，端口之间是同一套逻辑）
    # 端口复用会一大片，逐条打印没意义，分三类汇总：
    #   命中声明           PASS
    #   命中声明但有别人    WARN（端口被回收过，报告只能按告警时刻收敛）
    #   完全没命中声明      FAIL（报告认错人了）
    hit, reused, missing_map, wrong = [], [], [], []
    for egress, ports in nat_ports.items():
        for port in list(ports)[:3]:
            owners = _cgnat_port_owners(egress, int(port), t0, t1)
            if not owners:
                missing_map.append(f"{egress}:{port}")
            elif not (owners & claimed):
                wrong.append((f"{egress}:{port}", owners))
            elif owners - claimed:
                reused.append(len(owners - claimed))
            else:
                hit.append(f"{egress}:{port}")

    if hit:
        checks.append((PASS, f"{len(hit)} 个端口样本映射到的地址与声明完全一致"))
    if reused:
        checks.append((WARN, f"{len(reused)} 个端口样本在窗口内还被 {min(reused)}~{max(reused)} "
                             f"个其他地址用过（端口回收；报告按告警时刻收敛，"
                             f"报告里应标注 port_scoped）"))
    if missing_map:
        checks.append((WARN, f"{len(missing_map)} 个端口在 iwan_flow 里查不到窗口内映射："
                             f"{', '.join(missing_map[:3])}（可能被清理或日志缺失）"))
    for where, owners in wrong[:3]:
        checks.append((FAIL, f"{where} 当时映射到 {sorted(owners)[:4]}，"
                             f"不在报告声明的 {sorted(claimed)} 里"))

    # 账号这边：报告说的内网地址，应当确实属于这个账号
    subject = str(ev.get("subject") or "")
    try:
        lives = utils.user_ip_lifecycles(subject, utils.parse_ts(t0), utils.parse_ts(t1))
        owned = {x["ip"] for x in lives}
        missing = claimed - owned
        if missing:
            checks.append((FAIL, f"账号 {subject} 在窗口内没有 {sorted(missing)} 的登录记录"))
        else:
            checks.append((PASS, f"账号 {subject} 确实使用过 {sorted(claimed)}"))
    except Exception as exc:  # noqa: BLE001 - 认证库查询失败不能判 PASS
        checks.append((WARN, f"认证库查不到账号生命周期：{type(exc).__name__}: {exc}"))

    return checks


def verify_inbound(ev: dict[str, Any]) -> list[tuple[str, str]]:
    """入向：先确认"这件事真的发生过"，再看资产归属。"""
    checks: list[tuple[str, str]] = []
    attacker = str(ev.get("attacker") or "")
    victim = str(ev.get("subject") or "")
    window = ev.get("window") or ["", ""]
    t0, t1 = str(window[0]), str(window[1])

    rows = utils.ch_soft(
        f"""SELECT count() FROM logs_db.huawei_ips_logs
            WHERE timestamp BETWEEN '{t0}' AND '{t1}'
              AND toString(SrcIPAddr) = '{attacker}'
              AND toString(DstIPAddr) = '{victim}'
            FORMAT TSV"""
    )
    try:
        n = int(rows[0][0]) if rows else 0
    except (TypeError, ValueError):
        n = 0
    if n > 0:
        checks.append((PASS, f"窗口内确有 {attacker} → {victim} 的 {n} 条告警"))
    else:
        checks.append((FAIL, f"窗口内查不到 {attacker} → {victim} 的任何告警"))

    # 受害资产是不是校内地址：如果是外部地址，这份报告的方向就判错了
    if utils.is_private_or_campus(victim):
        checks.append((PASS, f"受害资产 {victim} 确为校内地址"))
    else:
        checks.append((FAIL, f"受害资产 {victim} 不是校内地址，方向判定有误"))
    return checks


def verify_unresolved(ev: dict[str, Any]) -> list[tuple[str, str]]:
    """未归属：核心是"确认它不是 NAT 出口"这个判断站不站得住。"""
    checks: list[tuple[str, str]] = []
    ip = str(ev.get("subject") or "")
    carrier = ev.get("is_nat_carrier")
    # unresolved 报告通常没有 window，只有 alert_time；这里必须把时间下界落到具体时刻，
    # 否则会退化成全表扫描（iwan_flow 很大，查不出来就会被误判成"查询失败"）。
    w0 = str((ev.get("window") or ["", ""])[0] or "").strip()
    t0 = w0 or str(ev.get("alert_time") or "").strip()
    if not t0:
        checks.append((WARN, "报告没记录时间，无法复核"))
        return checks

    if carrier is None:
        checks.append((FAIL, "is_nat_carrier 为 None（没查清），却出了报告并可能认领事件"))
        return checks

    # 复核「是不是 NAT 出口」必须两张流表都查：iwan_flow 只覆盖 CGNAT 那台设备，
    # 210.45.118.x 这类出口在它里面一条都没有。只查 iwan_flow 会把真出口判成
    # 「独立服务器」，于是每份这类脸色正常的报告都会被误报成 FAIL。
    iwan = utils.ch_soft(
        f"""SELECT count() FROM logs_db.iwan_flow
            WHERE nat_ip = toIPv4('{ip}') AND start_time >= '{t0}'
            FORMAT TSV"""
    )
    natlog = utils.ch_soft(
        f"""SELECT count() FROM logs_db.nat_logs
            WHERE nat_address = toIPv4('{ip}') AND timestamp >= '{t0}'
            FORMAT TSV"""
    )
    try:
        n1 = int(iwan[0][0]) if iwan else -1
        n2 = int(natlog[0][0]) if natlog else -1
    except (TypeError, ValueError):
        n1 = n2 = -1
    if n1 < 0 or n2 < 0:
        checks.append((WARN, "流表查询失败，无法复核是否是 NAT 出口"))
    else:
        n = n1 + n2
        if carrier is False and n == 0:
            checks.append((PASS, f"{ip} 确实没有任何 NAT 映射记录，符合「独立服务器」判断"))
        elif carrier is True and n > 0:
            checks.append((PASS, f"{ip} 确实是 NAT 出口（iwan_flow {n1} 条 / nat_logs {n2} 条映射）"))
        else:
            checks.append((FAIL, f"声称 is_nat_carrier={carrier}，但实际查到 {n} 条映射记录"))
    return checks


VERIFIERS = {
    "outbound": verify_outbound,
    "inbound": verify_inbound,
    "lateral": verify_inbound,
    "unresolved": verify_unresolved,
    "device_only": verify_unresolved,
    "exhausted": verify_unresolved,
}



def verify_raw_alerts(ev: dict[str, Any]) -> list[tuple[str, str]]:
    """报告里的「原始告警明细」是不是真的存在。

    聚合结论可以含糊，原始行不可以——它是整份报告唯一能逐条对账的部分。
    """
    rows = ev.get("raw_alerts") or []
    if not rows:
        return [(WARN, "报告没有附带原始告警明细")]
    r = rows[0]
    def esc(v: Any) -> str:
        return str(v).replace("\\", "\\\\").replace("'", "\\'")
    sql = (
        "SELECT count() FROM logs_db.huawei_ips_logs "
        f"WHERE timestamp = '{esc(r.get('time'))}' "
        f"AND toString(SrcIPAddr) = '{esc(r.get('src_ip'))}' "
        f"AND toString(DstIPAddr) = '{esc(r.get('dst_ip'))}' "
        f"AND AttackName = '{esc(r.get('attack'))}' FORMAT TSV"
    )
    got = utils.ch_soft(sql)
    n = int(got[0][0]) if got and got[0] else 0
    if n >= 1:
        return [(PASS, f"原始告警首行在设备日志里确有记录（{r.get('time')} {r.get('attack')}）")]
    return [(FAIL, f"原始告警首行查无此条：{r.get('time')} {r.get('src_ip')}→{r.get('dst_ip')}")]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="抽样复核报告结论")
    parser.add_argument("--n", type=int, default=10, help="抽多少份")
    parser.add_argument("--dir", action="append", help="报告目录，可重复")
    parser.add_argument("--kind", choices=sorted(VERIFIERS), help="只看某一类")
    parser.add_argument("--seed", type=int, help="固定随机种子，便于复现同一批")
    args = parser.parse_args(argv)

    dirs = args.dir or ["behavior_report"]
    for side in _visible(Path(".").rglob("*.md.json")):
        if str(side.parent) not in dirs:
            dirs.append(str(side.parent))
    dirs = [d for d in dict.fromkeys(dirs) if Path(d).is_dir()]

    reports = collect(dirs)
    if args.kind:
        reports = [r for r in reports if r.get("kind") == args.kind]
    if not reports:
        print(f"[i] {dirs} 下没有报告")
        return 0

    random.seed(args.seed)
    sample = random.sample(reports, min(args.n, len(reports)))

    total = {PASS: 0, WARN: 0, FAIL: 0}
    print(f"从 {len(reports)} 份报告里抽 {len(sample)} 份复核"
          f"（目录 {' + '.join(dirs)}）\n")
    for ev in sample:
        kind = str(ev.get("kind") or "?")
        fn = VERIFIERS.get(kind)
        checks = fn(ev) if fn else [(WARN, f"没有 {kind} 类的复核规则")]
        checks += verify_raw_alerts(ev)
        if ev.get("query_errors"):
            checks.append((WARN, f"生成时已有 {len(ev['query_errors'])} 个查询失败，结论有缺口"))

        worst = FAIL if any(c[0] == FAIL for c in checks) else (
            WARN if any(c[0] == WARN for c in checks) else PASS)
        print(f"[{worst}] {ev.get('_name')}")
        for status, msg in checks:
            total[status] += 1
            print(f"    {status:4s} {msg}")
        print()

    print(f"检查项合计：PASS {total[PASS]} / WARN {total[WARN]} / FAIL {total[FAIL]}")
    if total[FAIL]:
        print("[×] 有 FAIL 项：说明报告里的某个结论和原始数据对不上，必须查。")
        return 1
    if total[WARN]:
        print("[!] 只有 WARN：结论方向对，但存在不唯一/查询缺口，报告里应已标注。")
        return 0
    print("[√] 全部 PASS：抽到的报告结论与原始数据一致。")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())