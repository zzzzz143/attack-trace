# -*- coding: utf-8 -*-
"""连续按天运行调度、漏跑回补、断流重试、按日归档、保留期豁免与 Super-Agent 跨日同步自测。"""

from __future__ import annotations

import json
import sqlite3
import sys
import time
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

import daily_scheduler
import main_orchestrator
import web_platform
from super_agent.router import SuperAgentRouter
from super_agent.store import SuperAgentStore


def _wait_until_idle(sched: daily_scheduler.DailyScheduler, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if sched.get_running_job() is None:
            return
        time.sleep(0.08)
    raise AssertionError("等待后台批处理子进程结束超时")


def run_all() -> int:
    ok = True

    def check(cond: bool, msg: str) -> None:
        nonlocal ok
        print(("  [√] " if cond else "  [×] ") + msg)
        if not cond:
            ok = False

    with TemporaryDirectory(prefix="daily-sched-test-") as tmp:
        root = Path(tmp)
        db_path = root / "state.db"
        rep_dir = root / "behavior_report"
        sa_db = root / "super_agent.db"
        rep_dir.mkdir(parents=True, exist_ok=True)

        # 初始化假时钟：北京时间 2026-12-08 01:50:00（早于默认 02:30）
        cur_clock = [datetime(2026, 12, 8, 1, 50, 0, tzinfo=daily_scheduler.SHANGHAI_TZ)]
        outage_flag = [False]

        def fake_clock() -> datetime:
            return cur_clock[0]

        def fake_preflight() -> list[tuple[str, bool, str]]:
            if outage_flag[0]:
                return [("日志库 ClickHouse", True, "Connection refused 127.0.0.1:18001")]
            return []

        # 用轻量 Python 命令模拟 main_orchestrator 子进程：把目标日事件置为 done 并写出按日归档报告
        helper_script = root / "fake_orch.py"
        helper_script.write_text(
            """
import json, os, sqlite3, sys, time
from pathlib import Path

args = sys.argv[1:]
day = args[args.index("--date") + 1]
partition = "--partition-by-date" in args
sleep_sec = float(os.environ.get("FAKE_ORCH_SLEEP", "0"))
db = Path(os.environ["STATE_DB"])
rep = Path(os.environ["REPORT_DIR"])

conn = sqlite3.connect(str(db))
conn.execute(
    "INSERT OR IGNORE INTO daily_events (fingerprint, alert_date, src_ip, src_port, dst_ip, dst_port, "
    "protocol, attack_name, severity, action, direction, first_seen, last_seen, event_count, state) "
    "VALUES (?, ?, '198.51.100.9', 41111, '202.38.64.99', 80, 'TCP', 'ThinkPHP_RCE_Exploit', 'CRITICAL', 'Permit', 'INBOUND', ?, ?, 3, 'running')",
    (f"fp_in_{day}", day, f"{day} 10:00:00", f"{day} 10:01:00"),
)
conn.commit()
print(f"[*] 正在处理告警日 {day} ...", flush=True)
if sleep_sec > 0:
    time.sleep(sleep_sec)

conn.execute("UPDATE daily_events SET state='done', is_processed=1 WHERE alert_date = ?", (day,))
conn.commit()
conn.close()

out_dir = (rep / day / "inbound") if partition else (rep / "inbound")
out_dir.mkdir(parents=True, exist_ok=True)
md = out_dir / f"inbound_198.51.100.9_202.38.64.99_{day.replace('-', '')}_120000_abcd1234.md"
md.write_text(f"# {day} 测试报告\\n", encoding="utf-8")
md.with_suffix(".md.json").write_text(json.dumps({
    "kind": "inbound",
    "subject": "202.38.64.99",
    "attacker": "198.51.100.9",
    "alert_date": day,
    "alert_time": f"{day} 10:01:00",
    "window": [f"{day} 04:00:00", f"{day} 16:00:00"],
    "confidence": "exact",
    "raw_alerts": [{"src_ip": "198.51.100.9", "dst_ip": "202.38.64.99", "dst_port": 80, "protocol": "TCP",
                    "attack": "ThinkPHP_RCE_Exploit", "severity": "CRITICAL", "action": "Permit", "time": f"{day} 10:01:00"}],
}, ensure_ascii=False), encoding="utf-8")
print("[√] 认领复核：4 条，成立 4，不成立 0（退回 0 条，转人工 0 条）", flush=True)
""",
            encoding="utf-8",
        )

        sa_store = SuperAgentStore(db_path=sa_db)
        sa_router = SuperAgentRouter(store=sa_store, profile_path=root / "env_profile.json")
        reloads: list[int] = []

        def build_fake_cmd(day: str, cfg: dict) -> list[str]:
            return [sys.executable, "-u", str(helper_script), *daily_scheduler.build_orchestrator_argv(day, cfg)]

        sched = daily_scheduler.DailyScheduler(
            db_path=db_path,
            report_dir=rep_dir,
            on_index_reload=lambda: reloads.append(1),
            sa_sync_fn=lambda d, tier, cap: sa_router.sync_daily_findings(
                d, min_tier=tier, max_new_tickets=cap, state_db=db_path, report_dir=rep_dir,
            ),
            preflight_fn=fake_preflight,
            clock_fn=fake_clock,
            command_builder=build_fake_cmd,
        )

        print("1) 配置持久化与非法参数拦截")
        bad_rejected = False
        try:
            sched.update_config({"run_time": "26:99"})
        except ValueError:
            bad_rejected = True
        check(bad_rejected, "非法时间格式 26:99 被严格拦截")

        saved_cfg = sched.update_config({
            "enabled": True,
            "run_time": "2:30",
            "catchup_enabled": True,
            "catchup_days": 2,
            "retry_on_outage": True,
            "retry_interval_minutes": 20,
            "max_retries": 2,
            "severities": ["critical", "high", "INVALID"],
            "partition_by_date": True,
        })
        check(saved_cfg["run_time"] == "02:30", f"时间自动标准化为 02:30（实际 {saved_cfg['run_time']}）")
        check(saved_cfg["severities"] == ["CRITICAL", "HIGH"], f"等级白名单过滤生效: {saved_cfg['severities']}")

        print("2) 跨零点定时触发、停机漏跑由旧到新回补与收敛幂等")
        t_early = sched.tick_once()
        check(not t_early["triggered"] and t_early["reason"] == "before_run_time", "01:50 早于 02:30 时不提前触发")

        # 推进到 02:35，回补窗口为 2 天：应先补跑 2026-12-06 (catchup)，再跑 2026-12-07 (scheduled)
        cur_clock[0] = datetime(2026, 12, 8, 2, 35, 0, tzinfo=daily_scheduler.SHANGHAI_TZ)
        t1 = sched.tick_once()
        check(t1["triggered"] and t1["alert_date"] == "2026-12-06" and t1["trigger_type"] == "catchup",
              f"优先由旧到新回补漏跑日期 2026-12-06: {t1}")
        _wait_until_idle(sched)

        t2 = sched.tick_once()
        check(t2["triggered"] and t2["alert_date"] == "2026-12-07" and t2["trigger_type"] == "scheduled",
              f"回补完成后自动推进处理昨日 2026-12-07: {t2}")
        _wait_until_idle(sched)

        t3 = sched.tick_once()
        check(not t3["triggered"] and t3["reason"] == "nothing_due", "回补窗口全部收敛后幂等停驻，不重复空转")
        check((rep_dir / "2026-12-06" / "inbound").is_dir() and (rep_dir / "2026-12-07" / "inbound").is_dir(),
              "按日期分目录 behavior_report/YYYY-MM-DD/inbound/ 归档落盘成功")
        check(len(reloads) >= 2, f"批后自动回调刷新平台内存索引 ({len(reloads)} 次)")

        print("3) 数据源断流熔断与冷却自动重试")
        cur_clock[0] = datetime(2026, 12, 9, 2, 35, 0, tzinfo=daily_scheduler.SHANGHAI_TZ)
        outage_flag[0] = True
        t_out = sched.tick_once()
        _wait_until_idle(sched)
        out_job = sched.get_job(t_out["job_id"])
        check(out_job is not None and out_job["status"] == "failed" and out_job["is_outage"] == 1,
              "必需数据源断连时启动前探活当场熔断并标记 is_outage=1")

        # 冷却期内（仅过 5 分钟 < 20 分钟）绝不频繁重试
        cur_clock[0] = datetime(2026, 12, 9, 2, 40, 0, tzinfo=daily_scheduler.SHANGHAI_TZ)
        t_cool = sched.tick_once()
        check(not t_cool["triggered"], "未满重试冷却间隔时不密集重试")

        # 过 25 分钟且数据源恢复后自动发起 retry 并成功
        outage_flag[0] = False
        cur_clock[0] = datetime(2026, 12, 9, 3, 1, 0, tzinfo=daily_scheduler.SHANGHAI_TZ)
        t_retry = sched.tick_once()
        _wait_until_idle(sched)
        retry_job = sched.get_job(t_retry["job_id"])
        check(t_retry["triggered"] and t_retry["trigger_type"] == "retry" and retry_job["status"] == "succeeded",
              f"数据源恢复后自动触发 retry 并收敛成功: {t_retry}")

        print("4) 子进程平滑终止与 running 事件租约自动回收")
        import os
        os.environ["FAKE_ORCH_SLEEP"] = "8"
        try:
            manual = sched.trigger_run("2026-12-04", trigger_type="manual")
            check(manual["ok"], f"手工启动长耗时批次: {manual.get('job_id')}")
            # 另一调度器实例尝试并发启动必须被多进程租约锁拒绝
            sched_peer = daily_scheduler.DailyScheduler(db_path=db_path, report_dir=rep_dir, clock_fn=fake_clock)
            conflict = sched_peer.trigger_run("2026-12-03", trigger_type="manual")
            check(not conflict["ok"], f"多进程并发互斥锁生效: {conflict.get('error')}")

            time.sleep(0.9)
            c_res = sched_peer.request_cancel()
            check(c_res["ok"], "跨实例下达终止指令成功")
            _wait_until_idle(sched)
            c_job = sched.get_job(manual["job_id"])
            with closing(sqlite3.connect(db_path)) as conn:
                rem_running = conn.execute(
                    "SELECT count(*) FROM daily_events WHERE alert_date = '2026-12-04' AND state = 'running'"
                ).fetchone()[0]
                rem_pending = conn.execute(
                    "SELECT count(*) FROM daily_events WHERE alert_date = '2026-12-04' AND state = 'pending'"
                ).fetchone()[0]
            check(c_job["status"] == "cancelled" and rem_running == 0 and rem_pending >= 1,
                  f"任务终止后状态为 cancelled，running 租约清零并退回 pending ({rem_pending} 条)")
        finally:
            os.environ.pop("FAKE_ORCH_SLEEP", None)

        print("5) Super-Agent 跨日增量立案与同实体订阅并入 + 超期清理安全豁免")
        # 构造 2026-08-01（超期）与 2026-12-07（近期）两条跨阶段失陷闭环数据
        with closing(main_orchestrator.connect_state(str(db_path))) as conn:
            for d_day in ("2026-08-01", "2026-12-07", "2026-12-08"):
                conn.executemany(
                    """INSERT OR REPLACE INTO daily_events
                       (fingerprint, alert_date, src_ip, src_port, dst_ip, dst_port, protocol,
                        attack_name, severity, action, direction, first_seen, last_seen, event_count, state)
                       VALUES (?,?,?,?,?,?,'TCP',?,?,'Permit',?,?,?,?, 'done')""",
                    [
                        (f"cc_in_{d_day}", d_day, "198.51.100.77", 51234, "202.38.64.88", 8080,
                         "ThinkPHP_Remote_Code_Execution", "CRITICAL", "INBOUND", f"{d_day} 09:00:00", f"{d_day} 09:01:00", 2),
                        (f"cc_out_{d_day}", d_day, "202.38.64.88", 53333, "198.51.100.77", 4444,
                         "SilverFox_Trojan_C2_Beacon", "HIGH", "OUTBOUND", f"{d_day} 09:05:00", f"{d_day} 09:10:00", 5),
                    ],
                )
            # 额外插入一条超期的 needs_human 事件验证豁免
            conn.execute(
                """INSERT OR REPLACE INTO daily_events
                   (fingerprint, alert_date, src_ip, src_port, dst_ip, dst_port, protocol,
                    attack_name, severity, action, direction, first_seen, last_seen, event_count, state)
                   VALUES ('old_human_fp', '2026-07-15', '202.38.64.50', 1234, '1.1.1.1', 443, 'TCP',
                           'Suspicious_C2', 'HIGH', 'Permit', 'OUTBOUND', '2026-07-15 01:00:00', '2026-07-15 01:01:00', 1, 'needs_human')"""
            )
            conn.commit()

        # 落盘两份超期目录报告：一份普通超期可删，一份绑定到未结单 Super-Agent 工单必须豁免
        old_free_dir = rep_dir / "2026-08-01" / "inbound"
        old_free_dir.mkdir(parents=True, exist_ok=True)
        free_md = old_free_dir / "inbound_old_free.md"
        free_md.write_text("# expired free", encoding="utf-8")
        free_md.with_suffix(".md.json").write_text(json.dumps({"kind": "inbound", "subject": "202.38.64.70", "alert_date": "2026-08-01"}), encoding="utf-8")

        old_prot_dir = rep_dir / "2026-08-02" / "inbound"
        old_prot_dir.mkdir(parents=True, exist_ok=True)
        prot_md = old_prot_dir / "inbound_protected.md"
        prot_md.write_text("# protected by active SA ticket", encoding="utf-8")
        prot_md.with_suffix(".md.json").write_text(json.dumps({"kind": "inbound", "subject": "202.38.64.88", "alert_date": "2026-08-02"}), encoding="utf-8")

        s1 = sa_router.sync_daily_findings("2026-12-07", min_tier="P1", state_db=db_path, report_dir=rep_dir)
        check(s1["ok"] and s1["created"] >= 1, f"2026-12-07 首次增量立案成功: {s1}")
        # 同一日期重跑幂等
        s1_dup = sa_router.sync_daily_findings("2026-12-07", min_tier="P1", state_db=db_path, report_dir=rep_dir)
        check(s1_dup["created"] == 0 and s1_dup["skipped_synced"] >= 1, f"同日重复同步 100% 幂等跳过: {s1_dup}")
        # 次日同一受控主机 202.38.64.88 再次失陷外联 -> 复用并入同一工单
        s2 = sa_router.sync_daily_findings("2026-12-08", min_tier="P1", state_db=db_path, report_dir=rep_dir)
        check(s2["created"] == 0 and s2["merged_existing"] >= 1, f"跨日同实体自动并入既有活跃工单: {s2}")

        # 把超期报告绑定到该活跃工单上，验证保留期清理豁免
        active_tkt = sa_store.find_active_ticket_by_entity("host:202.38.64.88")
        sa_store.update_ticket_fields(active_tkt["ticket_id"], linked_report="2026-08-02/inbound/inbound_protected.md")

        prev = sched.preview_retention(report_retention_days=30, state_retention_days=30)
        check(prev["expired_report_files"] == 2, f"超期预览仅计入未受保护的 2 个文件 (.md+.md.json): {prev}")
        cleaned = sched.apply_retention(report_retention_days=30, state_retention_days=30)
        check(not free_md.exists() and prot_md.exists(), "超期清理删除普通旧报告，且严格豁免活跃工单关联报告")
        with closing(sqlite3.connect(db_path)) as conn:
            human_kept = conn.execute("SELECT count(*) FROM daily_events WHERE fingerprint = 'old_human_fp'").fetchone()[0]
        check(human_kept == 1 and cleaned["deleted_event_rows"] >= 2, "超期状态清理严格豁免 needs_human 待人工事件")

        print("6) Web 平台按日分目录索引与 /api/schedule/* 全接口契约验证")
        with patch.dict(web_platform._STATE, {"report_dir": str(rep_dir), "db_path": str(db_path)}), \
             patch.object(web_platform, "_yesterday", return_value="2026-12-08"), \
             patch.object(web_platform, "_SA_ROUTER", sa_router), \
             patch.object(web_platform, "_SCHEDULER", None):
            web_platform.reload_index()
            with web_platform.app.test_client() as client:
                ov = client.get("/api/overview").get_json()
                check("schedule" in ov and ov["schedule"]["config"]["run_time"] == "02:30",
                      "/api/overview 返回昨日总览联动的 schedule 运行态")
                page = client.get("/schedule")
                check(page.status_code == 200 and 'id="view-schedule"' in page.get_data(as_text=True),
                      "/schedule 独立路由渲染正常")
                st_api = client.get("/api/schedule/state").get_json()
                check(len(st_api["recent_runs"]) >= 3, f"/api/schedule/state 返回历史运行台账 ({len(st_api['recent_runs'])} 条)")
                bad_cfg_res = client.post("/api/schedule/config", json={"run_time": "99:00"})
                check(bad_cfg_res.status_code == 400, "/api/schedule/config 对非法时间返回 HTTP 400")
                ok_cfg_res = client.post("/api/schedule/config", json={"run_time": "03:15", "catchup_days": 5})
                check(ok_cfg_res.status_code == 200 and ok_cfg_res.get_json()["config"]["run_time"] == "03:15",
                      "/api/schedule/config 更新每日启动时间至 03:15 持久化成功")
                # 验证按日期子目录归档的报告可正常在历史检索与详情接口读取
                rep_hist = client.get("/api/reports?scope=history&from=2026-12-06&to=2026-12-07").get_json()
                check(rep_hist["total"] >= 2 and any("2026-12-07/inbound/" in x["id"] for x in rep_hist["items"]),
                      "按日分目录归档报告在 /api/reports 检索与相对 ID 映射正常")
                sample_id = next(x["id"] for x in rep_hist["items"] if "2026-12-07/inbound/" in x["id"])
                det = client.get(f"/api/report_detail?id={sample_id}").get_json()
                check("2026-12-07 测试报告" in det["markdown"], "/api/report_detail 读取按日分目录报告正文成功")

    print("\n" + ("连续运行与定时调度自测：全部通过" if ok else "连续运行与定时调度自测：存在失败项"))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(run_all())
