# -*- coding: utf-8 -*-
"""方案 1/3/4 专项自测：长连接与连接池复用、三库独立限流闸门、Single-Flight 时间桶缓存与认领复核零重查。"""

from __future__ import annotations

import sqlite3
import sys
import threading
import time
from contextlib import closing
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import pymysql
import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

import claim_audit
import main_orchestrator
import utils


def run_all() -> int:
    ok = True

    def check(cond: bool, msg: str) -> None:
        nonlocal ok
        print(("  [√] " if cond else "  [×] ") + msg)
        if not cond:
            ok = False

    utils.clear_caches()

    # ------------------------------------------------------------------
    # 1. 方案 1：ClickHouse HTTP Keep-Alive Session + 压缩参数 + 空闲断线自动重建重试
    # ------------------------------------------------------------------
    print("1) ClickHouse HTTP 长连接 Session、压缩开关与断流重连重试")
    s1 = utils._get_http_session()
    s2 = utils._get_http_session()
    check(s1 is s2 and s1.trust_env is False, "ClickHouse 复用持久 requests.Session 且禁用系统代理注册表轮询")
    check("gzip" in s1.headers.get("Accept-Encoding", ""), "ClickHouse Session 默认启用 gzip 响应压缩头")

    post_calls: list[dict] = []

    class _FakeResp:
        status_code = 200
        text = "1\n"

    class _FlakySession:
        def __init__(self, should_fail: bool):
            self.should_fail = should_fail

        def post(self, url, **kw):
            post_calls.append(kw)
            if self.should_fail:
                raise requests.exceptions.ConnectionError("SSH keepalive closed by peer")
            return _FakeResp()

        def close(self):
            pass

    sessions = [_FlakySession(True), _FlakySession(False)]
    with patch.object(utils, "_get_http_session", side_effect=lambda reset=False: sessions[1 if reset else 0]):
        resp = utils.clickhouse_post("http://127.0.0.1:18001", params={"user": "default"})
        check(resp.status_code == 200 and len(post_calls) == 2,
              f"空闲连接被对端关闭时自动重建连接池并透明重试成功 (调用 {len(post_calls)} 次)")
        check(post_calls[-1]["params"].get("enable_http_compression") == "1",
              "自动注入 ClickHouse enable_http_compression=1 参数")

    # ------------------------------------------------------------------
    # 2. 方案 1：MariaDB LIFO 连接池复用、autocommit=True 与首句 2006 断线透明重连
    # ------------------------------------------------------------------
    print("2) MariaDB 线程安全连接池复用与首句 2006/2013 断线透明重连")
    utils._drain_maria_pool()
    created_conns: list[_FakeMariaConn] = []

    class _FakeCursor:
        def __init__(self, conn: "_FakeMariaConn"):
            self._conn = conn
            self.last_val = None

        def execute(self, q, args=None):
            if self._conn.drop_next_execute:
                self._conn.drop_next_execute = False
                self._conn.open = False
                raise pymysql.err.OperationalError(2006, "MySQL server has gone away")
            self.last_val = (q, args)
            return 1

        def fetchone(self):
            return ("ok_row",)

        def close(self):
            pass

    class _FakeMariaConn:
        def __init__(self, **kw):
            self.kw = kw
            self.open = True
            self.drop_next_execute = False
            self.closed_count = 0

        def cursor(self):
            return _FakeCursor(self)

        def ping(self, reconnect=True):
            if not self.open:
                raise pymysql.err.OperationalError(2006, "gone")

        def close(self):
            self.open = False
            self.closed_count += 1

    def fake_connect(**kw):
        c = _FakeMariaConn(**kw)
        created_conns.append(c)
        return c

    with patch.object(pymysql, "connect", side_effect=fake_connect):
        for _ in range(12):
            res = utils.maria_soft(lambda cur: (cur.execute("SELECT 1"), cur.fetchone())[1])
            assert res == ("ok_row",)
        check(len(created_conns) == 1, f"连续 12 次查询仅建立 1 条底层连接 (实际 {len(created_conns)})")
        check(created_conns[0].kw.get("autocommit") is True, "连接池强制开启 autocommit=True 保证 MVCC 最新读视图")

        # 模拟池中复用连接在 SSH 隧道空闲后断流 (OperationalError 2006)，验证首条语句透明重连
        created_conns[0].drop_next_execute = True
        res_after_drop = utils.maria_soft(lambda cur: (cur.execute("SELECT 2"), cur.fetchone())[1])
        check(res_after_drop == ("ok_row",) and len(created_conns) == 2,
              "池中旧连接首句报 2006 断线时自动替换新连接并透明执行成功")

        # 验证查询内部抛异常时坏连接直接销毁、绝不放回空闲池
        pool_before = utils._MARIA_IDLE_POOL.qsize()
        try:
            with utils.maria() as _cur:
                raise RuntimeError("boom inside block")
        except RuntimeError:
            pass
        check(utils._MARIA_IDLE_POOL.qsize() == pool_before - 1, "异常退出的连接被主动销毁，不污染连接池")
        utils._drain_maria_pool()

    # ------------------------------------------------------------------
    # 3. 方案 3：三库独立限流闸门（_CH1_GATE 占满时不阻塞 _CH2_GATE 与 _MARIA_GATE）
    # ------------------------------------------------------------------
    print("3) 三台数据库独立并发闸门解耦验证")
    fake_ch1_gate = threading.Semaphore(1)
    fake_ch1_gate.acquire()  # 模拟日志库 18001 的全部并发槽位被百亿流表慢查询占满
    try:
        with patch.object(utils, "_CH1_GATE", fake_ch1_gate), \
             patch.object(utils, "_ch2_ungated", return_value=[["sw1"]]):
            t0 = time.monotonic()
            ch2_res = utils.ch2("SELECT 1")
            dt_ms = (time.monotonic() - t0) * 1000
            check(ch2_res == [["sw1"]] and dt_ms < 100,
                  f"CH1 满载阻塞期间，设备库 CH2 独立闸门毫秒级直通 ({dt_ms:.1f}ms)")
    finally:
        fake_ch1_gate.release()

    # ------------------------------------------------------------------
    # 4. 方案 4：Single-Flight 并发合并 + 时间分桶 + Fail-Closed 故障不缓存 + 认领复核零重查
    # ------------------------------------------------------------------
    print("4) Single-Flight 并发合并、时间桶对齐、故障态拒缓存与 claim_audit 零重查")
    utils.clear_caches()
    probe_hits = [0]
    probe_fail = [False]

    def slow_ch(sql, timeout=None):
        probe_hits[0] += 1
        time.sleep(0.06)
        if probe_fail[0]:
            raise utils.CHError("ClickHouse connection timeout")
        return [["1"]]

    saved_ch = utils.ch
    try:
        utils.ch = slow_ch
        # a) 故障态 (返回 None) 严禁写入缓存
        probe_fail[0] = True
        r_fail = utils.appears_as_nat_carrier("222.195.81.73", "2026-11-01 10:00:01", "2026-11-03 10:00:01")
        check(r_fail is None, "数据源故障时 appears_as_nat_carrier 返回 None")

        # b) 恢复后 8 个线程按不同秒级时间戳并发查询同一出口 -> Single-Flight + 1h 分桶合并为 1 次真实查询！
        probe_fail[0] = False
        probe_hits[0] = 0
        results_8: list[bool | None] = [None] * 8

        def _worker(i: int) -> None:
            sec = f"{i * 5:02d}"
            results_8[i] = utils.appears_as_nat_carrier(
                "222.195.81.73", f"2026-11-01 10:01:{sec}", f"2026-11-03 10:01:{sec}"
            )

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        check(all(x is True for x in results_8) and probe_hits[0] == 2,
              f"8 个并发线程不同秒级时间戳查询同一出口，经 1h 分桶+Single-Flight 仅触发 1 组(2张表)底层查询 (实际 {probe_hits[0]} 次 SQL)")
    finally:
        utils.ch = saved_ch

    # c) resolve_identity -> claim_audit 批内复用 + 同五维键去重
    with TemporaryDirectory(prefix="perf-claim-") as tmp:
        db_p = Path(tmp) / "state.db"
        rep_dir = Path(tmp) / "reports" / "2026-11-02" / "outbound"
        rep_dir.mkdir(parents=True)
        rep_file = rep_dir / "outbound_alice_20261102_120000_11223344.md"
        rep_file.write_text("# alice", encoding="utf-8")

        with closing(main_orchestrator.connect_state(str(db_p))) as conn:
            # 同一五元组时刻下有 6 条不同签名的被认领事件
            for idx in range(6):
                conn.execute(
                    """INSERT INTO daily_events
                       (fingerprint, alert_date, src_ip, src_port, dst_ip, dst_port, protocol,
                        attack_name, severity, action, direction, first_seen, last_seen,
                        event_count, state, is_processed, analysis_kind, report_path, processed_at)
                       VALUES (?, '2026-11-02', '202.38.70.15', 51200, '198.51.100.20', ?, 'TCP',
                               ?, 'HIGH', 'Permit', 'OUTBOUND', '2026-11-02 14:20:00', '2026-11-02 14:20:00',
                               1, 'done', 1, 'related', ?, '2026-11-02 15:00:00')""",
                    (f"fp_claim_{idx}", 80 + idx, f"Sig_{idx}", str(rep_file)),
                )
            conn.commit()

        id_calls = [0]
        saved_ident = utils.identity_by_ip
        try:
            def counting_ident(ip, t0, t1, at=None, tol=None):
                id_calls[0] += 1
                return {"ip": ip, "username": "alice", "mac": "aabbccddeeff", "direct": True, "ambiguous_accounts": []}

            utils.identity_by_ip = counting_ident
            # 模拟跑批阶段 Worker 已调用过一次 resolve_identity
            at_dt = utils.parse_ts("2026-11-02 14:20:00")
            r_pre = utils.resolve_identity(
                "202.38.70.15", port=51200,
                t0=utils.fmt(at_dt - timedelta(hours=6)),
                t1=utils.fmt(at_dt + timedelta(hours=6)),
                at="2026-11-02 14:20:00",
                dest_ip="198.51.100.20",
            )
            assert r_pre["identity"]["username"] == "alice"
            # 验证深拷贝保护：外部篡改返回值不影响缓存
            r_pre["identity"]["username"] = "corrupted"

            calls_before_audit = id_calls[0]
            stats = claim_audit.audit_claims(str(db_p), report_dir=str(rep_dir), reset_bad=False, log=lambda _m: None)
            check(stats["checked"] == 6 and stats["ok"] == 6 and id_calls[0] == calls_before_audit,
                  f"收尾复核 6 条事件 100% 命中批内缓存与五维去重，零额外数据库查询 (新增查询={id_calls[0] - calls_before_audit})")
        finally:
            utils.identity_by_ip = saved_ident

    print("\n" + ("方案 1/3/4 性能优化与安全隔离自测：全部通过" if ok else "存在失败项"))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(run_all())
