"""校验"关联标记"是否越界。

并发跑完之后，状态库里会有一批 state=done / analysis_kind=related 的事件，
它们是被某份报告"顺手标掉"的。这个脚本反过来检查每一份报告：

  1. 入向报告只能认领 同一 (攻击者, 资产) 且落在报告时间窗口内的告警，
     外加报告里明确声明"已合并"的横向扩散目标；
  2. 出向报告只能认领 同一 NAT 端口（而不是整个公网出口）且落在窗口内的告警。

任何一条被标掉的事件，如果找不到一份真正覆盖它的报告，就报出来。
这类漏标不会导致报错，只会让告警悄悄消失，所以必须主动查。
"""
from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
from utils import fmt



def _visible(paths):
    """跳过 _ 开头的工作目录（备份、临时产物），它们不是正式报告。"""
    return [p for p in paths if not any(part.startswith("_") for part in p.parts)]


def _int(value, default=-1):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def load_claims(report_dir: str = "behavior_report") -> list[dict]:
    """从每份报告的 sidecar 里读出它"有权认领"的范围。"""
    claims: list[dict] = []
    for side in _visible(sorted(Path(report_dir).rglob("*.md.json"))):
        try:
            ev = json.loads(side.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            continue
        kind = ev.get("kind")
        if kind in ("unresolved", "device_only", "exhausted"):
            # 独立公网服务器（确认不是 NAT 出口）的报告声称覆盖该源「当日全部对外行为」，
            # 所以它的认领范围是 整个 alert_date + 该源 IP，与端口、时刻无关。
            # 判定为 None（查不清）时不得认领任何事件。
            if ev.get("is_nat_carrier") is False:
                claims.append({"kind": "server", "src": ev.get("subject"),
                               "date": str(ev.get("alert_time") or "")[:10]})
            continue
        window = ev.get("window")
        if not window or len(window) != 2:
            continue
        if kind in ("inbound", "lateral"):
            claims.append({
                "kind": "pair", "window": tuple(window),
                "src": ev.get("attacker"), "dst": ev.get("subject"),
                # 横向扩散里被明确"合并"的目标：报告认领它们，但仅限窗口内、
                # 且必须出现在报告的证据里（不能凭空标一对没写进报告的）。
                "also": set(ev.get("spread_merged") or []),
            })
        elif kind == "outbound":
            claims.append({"kind": "nat", "window": tuple(window),
                           "ports": {ip: set(v) for ip, v in (ev.get("nat_ports") or {}).items()}})
            # 固定 IP 用户没有 NAT 端口，报告认领的范围是"这个 IP 在窗口内的行为"
            for ip in ev.get("static_ips") or []:
                claims.append({"kind": "ip", "window": tuple(window), "src": ip})
            # 轮转直连公网地址：只认领本人在该地址上的在线时段（claim_spans）
            spans = ev.get("claim_spans") or []
            spans_ip = ev.get("claim_spans_ip")
            if spans and spans_ip:
                claims.append({
                    "kind": "spans",
                    "src": str(spans_ip),
                    "spans": [(str(s[0]), str(s[1])) for s in spans if isinstance(s, (list, tuple)) and len(s) >= 2],
                })
            # 同账号并入的告警：报告末尾逐条列了它们（sidecar 里是 merged_alerts），
            # 认领范围精确到那一条 (出口, 端口, 目的, 时刻)，不是整段窗口。
            for m in ev.get("merged_alerts") or []:
                if len(m) >= 5:
                    claims.append({"kind": "merged", "src": m[1], "sport": _int(m[2]),
                                   "dst": m[3], "seen": m[0]})
    return claims


def covered(claims: list[dict], src: str, dst: str, sport: int, seen: str,
            alert_date: str = "") -> bool:
    for c in claims:
        if c["kind"] == "server":
            # 认领范围是"该源这一整天的全部对外行为"，所以比的是告警日期，
            # 不是 last_seen 的日期——跨零点的窗口里 last_seen 会是第二天。
            if c["src"] == src and (alert_date == c["date"] or seen[:10] == c["date"]):
                return True
            continue
        if c["kind"] == "merged":
            # 并入的告警可能在画像窗口之外（同一天里另一段时间），所以不参与窗口判断，
            # 但必须精确等于报告里列出的那一条。
            if (c["src"] == src and c["sport"] == sport
                    and c["dst"] == dst and c["seen"] == seen):
                return True
            continue
        if c["kind"] == "spans":
            if c["src"] == src and any(s0 <= seen <= s1 for s0, s1 in c["spans"]):
                return True
            continue
        if not (c["window"][0] <= seen <= c["window"][1]):
            continue
        if c["kind"] == "pair":
            if c["src"] == src and (c["dst"] == dst or dst in c.get("also", ())):
                return True
        elif c["kind"] == "ip":
            if c["src"] == src:
                return True
        else:
            if sport in c["ports"].get(src, set()):
                return True
    return False


def main() -> int:
    # 报告可能分散在多个目录（--out 试跑过就会这样）。审计要把它们**全部**读进来，
    # 只读一个目录会把另一个目录认领过的事件全判成"没有报告覆盖"。
    # 默认自动发现工作目录下一层的所有报告目录，--dir 用于额外指定。
    report_dirs = {"behavior_report"}
    for side in _visible(Path(".").rglob("*.md.json")):
        report_dirs.add(str(side.parent))
    argv = sys.argv[1:]
    for i, arg in enumerate(argv):
        if arg == "--dir" and i + 1 < len(argv):
            report_dirs.add(argv[i + 1])
        elif arg.startswith("--dir="):
            report_dirs.add(arg.split("=", 1)[1])
    report_dirs = sorted(d for d in report_dirs if Path(d).is_dir())

    conn = sqlite3.connect("state.db")
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        """SELECT fingerprint, src_ip, dst_ip, src_port, last_seen, alert_date, note
           FROM daily_events WHERE state = 'done' AND analysis_kind = 'related'"""
    ).fetchall()
    claims: list[dict] = []
    for d in report_dirs:
        claims.extend(load_claims(d))
    bad = [r for r in rows
           if not covered(claims, r["src_ip"], r["dst_ip"], int(r["src_port"] or -1),
                          r["last_seen"], r["alert_date"] or "")]

    print(f"报告目录 {' + '.join(report_dirs)} / 报告数 {len(claims)} / "
          f"被关联标记的事件 {len(rows)} 条")
    if not rows:
        print("没有关联标记，跳过")
        return 0
    if not bad:
        print("ALL OK：每一条被标记的事件都有报告真正覆盖")
        return 0
    print(f"\n[!] {len(bad)} 条被标记，但没有任何报告覆盖：")
    for r in bad[:20]:
        print(f"  {r['src_ip']:16s}:{r['src_port']:<6} -> {r['dst_ip']:16s} {r['last_seen']}  {r['note']}")

    if "--reset-uncovered" in sys.argv:
        conn.executemany(
            """UPDATE daily_events
               SET state='pending', is_processed=0, analysis_kind=NULL,
                   processed_at=NULL, note='越界标记已撤销（check_marking）'
               WHERE fingerprint = ?""",
            [(r["fingerprint"],) for r in bad],
        )
        conn.commit()
        print(f"[√] 已把 {len(bad)} 条退回待处理队列")
        return 0
    print("\n提示：加 --reset-uncovered 可把这些越界标记退回待处理")
    return 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())