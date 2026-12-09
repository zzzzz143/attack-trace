"""关联标记的回归自测：不需要数据库，也不碰真实状态库。

背景：报告跑完会顺手把「已经被它覆盖」的事件标成已处理。标多了不会报错，
只会让告警悄悄消失，所以这个逻辑必须能被单独测。

三个必须成立的不变式：
  1. 入向只认领 落在报告窗口内 且 同一 (攻击者, 资产) 的事件；
     窗口之外的同链路事件必须留在队列里，不能被吃掉。
  2. 出向只认领 同一 NAT 端口 的事件。公网出口是多人共用的，
     同一出口下别的端口（别人）必须留在队列里。
  3. 端口集合为空时一条都不标——宁可多分析，不要误并。

运行：python selftest_marking.py
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

# 必须在 import config / utils / main_orchestrator 之前指到临时库。
# 注意：utils 也会 import config，所以它同样得放在设置环境变量之后——
# 提前导入会让 config 读走真实 STATE_DB，自测就会写进生产库。
_TMP = Path(__file__).resolve().parent / ".selftest_state.db"
for _p in (_TMP, _TMP.with_name(_TMP.name + "-journal")):
    _p.unlink(missing_ok=True)
os.environ["STATE_DB"] = str(_TMP)

import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
import main_orchestrator as mo  # noqa: E402
import utils  # noqa: E402
from utils import fmt, parse_ts  # noqa: E402

DAY = "2026-11-02"
ATTACKER = "63.124.161.12"
VICTIM = "210.45.118.13"


def _insert(conn, fp, *, src, sport=0, dst="1.1.1.1", dport=80, seen,
            direction="INBOUND", state="pending"):
    conn.execute(
        """INSERT INTO daily_events
           (fingerprint, alert_date, src_ip, src_port, dst_ip, dst_port, protocol,
            attack_name, severity, action, event_count, first_seen, last_seen,
            direction, state, created_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (fp, DAY, src, sport, dst, dport, "TCP", "Some_Attack", "HIGH", "Permit",
         1, seen, seen, direction, state, seen),
    )


def _state(conn, fp):
    return conn.execute("SELECT state, analysis_kind FROM daily_events WHERE fingerprint=?",
                        (fp,)).fetchone()


def main() -> int:
    conn = mo.connect_state()
    failures: list[str] = []

    def check(cond, msg):
        if not cond:
            failures.append(msg)

    # ---- 场景一：入向，同链路但有事件落在窗口外 ------------------------------
    _insert(conn, "in_window", src=ATTACKER, dst=VICTIM, seen="2026-11-02 10:00:00")
    _insert(conn, "out_of_window", src=ATTACKER, dst=VICTIM, seen="2026-11-02 23:00:00")
    _insert(conn, "other_victim", src=ATTACKER, dst="210.45.118.99", seen="2026-11-02 10:05:00")
    conn.commit()

    marked = mo.mark_related(conn, DAY, [(ATTACKER, VICTIM)], "parent000001",
                             ("2026-11-02 04:00:00", "2026-11-02 16:00:00"))
    check(marked == 1, f"入向应只标 1 条（窗口内），实际 {marked}")
    check(_state(conn, "in_window")[0] == "done", "窗口内事件未被标记")
    check(_state(conn, "out_of_window")[0] == "pending",
          "窗口外的同链路事件被误标了（就是在漏掉晚上的告警）")
    check(_state(conn, "other_victim")[0] == "pending",
          "横向扩散的其它受害资产被误标了（它自己还没被分析过）")

    # 窗口缺失时必须一条都不标（宁可不标，也不要猜）
    marked = mo.mark_related(conn, DAY, [(ATTACKER, VICTIM)], "parent000002", None)
    check(marked == 0, f"没有窗口时不该标任何事件，实际标了 {marked}")

    # ---- 场景二：出向，同一出口不同 NAT 端口 --------------------------------
    EGRESS = "210.45.76.209"
    for fp, port, seen in [
        ("same_user", 50001, "2026-11-02 12:00:00"),     # 本人的另一个端口
        ("other_user", 50002, "2026-11-02 12:30:00"),    # 同一出口，别人
        ("user_outside", 50001, "2026-11-03 06:00:00"),  # 本人端口，但在窗口外
    ]:
        _insert(conn, fp, src=EGRESS, sport=port, seen=seen, direction="OUTBOUND")
    conn.execute("UPDATE daily_events SET state='pending' WHERE fingerprint='same_user'")
    conn.commit()

    # 认领要逐条核映射区间，自测里没有真库：注入一张只覆盖本人那条的区间表
    real_spans = mo.utils.claim_spans
    mo.utils.claim_spans = lambda ips, exits, t0, t1, **kw: {
        (EGRESS, 50001): [("2026-11-02 11:59:00", "2026-11-02 12:01:00", "1.1.1.1", 80)]
    }
    covered = {"t0": "2026-11-02 06:00:00", "t1": "2026-11-02 18:00:00",
               "ports": {EGRESS: [50001]},
               "lives": [{"ip": "100.64.1.1", "start": "2026-11-02 11:00:00",
                          "end": "2026-11-02 13:00:00"}]}
    marked = mo._mark_covered(conn, DAY, covered, "parent000003")
    check(marked == 1, f"出向应只标 1 条（同端口同窗口），实际 {marked}")
    check(_state(conn, "same_user")[0] == "done", "本人同端口事件未被标记")
    check(_state(conn, "other_user")[0] == "pending",
          "同一出口下别人的事件被误标了（公网出口是多人共用的）")
    check(_state(conn, "user_outside")[0] == "pending", "窗口外的事件被误标了")

    # 取不到映射区间（比如库查不到）→ 一条都不标：宁可回队列，不能凭端口集合划掉
    conn.execute("UPDATE daily_events SET state='pending', analysis_kind=NULL "
                 "WHERE fingerprint='same_user'")
    conn.commit()
    mo.utils.claim_spans = lambda ips, exits, t0, t1, **kw: {}
    marked = mo._mark_covered(conn, DAY, covered, "parent000004")
    check(marked == 0, f"取不到映射区间时不该标任何事件，实际标了 {marked}")
    mo.utils.claim_spans = real_spans

    # 端口集合为空 → 一条都不标
    conn.execute("UPDATE daily_events SET state='pending', analysis_kind=NULL "
                 "WHERE fingerprint='same_user'")
    conn.commit()
    marked = mo._mark_covered(conn, DAY, {"t0": "2026-11-02 06:00:00",
                                          "t1": "2026-11-02 18:00:00", "ports": {},
                                          "lives": [{"ip": "100.64.1.1",
                                                     "start": "2026-11-02 11:00:00",
                                                     "end": "2026-11-02 13:00:00"}]},
                              "parent000005")
    check(marked == 0, f"端口集合为空时不该标任何事件，实际标了 {marked}")

    # ---- 场景三：NAT 出口判定失败时必须返回 None ----------------------------
    # 用注入故障来模拟，不能依赖"此刻数据库正好连不上"——那样测试结果会随环境变化
    real_ch = mo.utils.ch

    def _boom(*_a, **_k):
        raise mo.utils.CHError("simulated outage")

    mo.utils.ch = _boom
    try:
        carrier = mo.utils.appears_as_nat_carrier(
            "222.195.81.92", parse_ts("2026-11-02 00:00:00"), parse_ts("2026-11-03 00:00:00"))
    finally:
        mo.utils.ch = real_ch
    check(carrier is None,
          f"数据源不可用时 appears_as_nat_carrier 应返回 None，实际 {carrier!r}"
          "（返回 False 会让上层按 IP 误并别人的告警）")

    # ---- 场景四：横向扩散的合并取舍 -----------------------------------------
    import analyze_inbound as ai

    spread = [
        ["202.38.1.1", "80", "NMAP_Scanner_SIP_Service_Detection", "30", "2026-11-02 07:00:00", "2026-11-02 07:30:00"],
        ["202.38.1.2", "443", "Stratum_Mining_Protocol_xmrig_submit_Message", "2", "2026-11-02 08:00:00", "2026-11-02 08:01:00"],
        ["202.38.1.3", "22", "SSH_Brute_Force", "9", "2026-11-02 09:00:00", "2026-11-02 09:05:00"],
        ["202.38.1.2", "443", "Monero_Login_Protocol_detection", "1", "2026-11-02 08:02:00", "2026-11-02 08:02:00"],
    ]
    merged, escalated, hit = ai._spread_plan(spread)
    check(merged == ["202.38.1.1", "202.38.1.3"],
          f"普通扫描目标应可合并，实际 merged={merged}")
    check(escalated == ["202.38.1.2"],
          f"命中挖矿的目标必须单列，实际 escalated={escalated}")
    check("202.38.1.2" in hit and "Mining" in hit["202.38.1.2"],
          f"单列原因应记录命中关键词，实际 {hit}")

    real_merge = mo.config.SPREAD_MERGE
    mo.config.SPREAD_MERGE = False
    try:
        evidence_merged = ai._spread_plan(spread)[0]
    finally:
        mo.config.SPREAD_MERGE = real_merge
    check(evidence_merged == ["202.38.1.1", "202.38.1.3"],
          "关掉合并开关不应影响单列判定（是否真的标记由上层用 config 决定）")

    # ---- 场景五：熔断判定的分类 ---------------------------------------------
    # 只有"连不上数据源"才该熔断。单条数据有问题（非法 IP、缺字段）不该触发，
    # 否则一个脏数据就能把整批任务叫停。
    outage = [
        "ClickHouse 请求失败: ConnectionError: Connection refused",
        "HTTP 503: Service Unavailable",
        'DBError: MariaDB 查询失败: (2003, "Can\'t connect to MySQL server")',
        "Read timed out.",
    ]
    other = [
        "ValueError: 非法 IP 地址: 999.1.1.1",
        "KeyError: 'window'",
        "IndexError: list index out of range",
    ]
    for text in outage:
        check(mo._looks_like_outage(text), f"应判定为数据源中断：{text[:40]}")
    for text in other:
        check(not mo._looks_like_outage(text), f"不该判定为数据源中断：{text[:40]}")

    # ---- 场景六：事件类别判定 -----------------------------------------------
    # 同一个"隧道"签名，出向是违规外联、入向是入侵，方向判错就会把外部打进来的
    # Chisel 当成"学生用梯子"排到队尾。
    check(utils.category_of("Proxy_Tool_ZeroTier_Udp", "OUTBOUND") == "misuse", "出向 ZeroTier 应为违规外联")
    check(utils.category_of("Chisel_tunnel_tool_communication", "INBOUND") == "intrusion",
          "入向隧道应为入侵（不能当成校内违规外联）")
    check(utils.category_of("Exploit_Chisel_tunnel", "OUTBOUND") == "intrusion", "带 Exploit 的一律入侵")
    check(utils.category_of("Generic_SQL_Injection_Attack", "INBOUND") == "intrusion", "SQL 注入应为入侵")
    check(utils.category_of("Web_Crawler_Bytespider", "INBOUND") == "other", "爬虫不在两类里")

    conn.close()
    _TMP.unlink(missing_ok=True)
    if failures:
        print("[×] 自测失败：")
        for f in failures:
            print("   -", f)
        return 1
    print("[√] 关联标记自测全部通过（入向窗口 / 出向端口 / 判定失败不误并）")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())