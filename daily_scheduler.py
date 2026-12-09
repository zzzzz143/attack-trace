# -*- coding: utf-8 -*-
"""连续按天生产运行调度器：定时触发 (T-1) · 探活与断流重试 · 漏跑自动回补 · 按日归档与保留期治理 · 批后联动。

设计要点：
  1. 状态单一真值（SQLite `state.db`）：`scheduler_config`、`daily_job_runs`、`scheduler_lock` 全部落库，
     多端口或多进程部署时共享同一份配置与运行台账，通过租约锁保证同一时刻绝不双跑。
  2. 子进程隔离执行：通过 `subprocess.Popen` 拉起 `main_orchestrator.py`，实时捕获日志流与事件进度，
     支持前端一键平滑终止（终止后自动释放 `daily_events` 中未完成任务的 `running` 租约回 `pending`）。
  3. 跨零点数据落盘缓冲：按北京时间 (`Asia/Shanghai`, UTC+8) 调度，默认 `02:30` 启动前一日 (`T-1`) 分析，
     避开跨零点 NAT 流表与 90 分钟交换机慢表 (`vlan_info` / `lldp_neighbors`) 落盘延迟窗口。
  4. 批后闭环联动：任务完成后自动回调刷新平台内存索引、增量同步高危攻击链至 Super-Agent 工单池，
     并按策略执行超期归档清理（自动豁免未结单高危工单关联报告与未决人工移交事件）。
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
from contextlib import closing
from datetime import date, datetime, time as dt_time, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

import attack_chain
import config
import main_orchestrator

SHANGHAI_TZ = timezone(timedelta(hours=8), "Asia/Shanghai")
_TIME_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
VALID_CATEGORIES = ("intrusion", "misuse", "other")

SCHEDULER_SCHEMA = """
CREATE TABLE IF NOT EXISTS scheduler_config (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    config_json TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS daily_job_runs (
    job_id             TEXT PRIMARY KEY,
    alert_date         TEXT NOT NULL,
    trigger_type       TEXT NOT NULL,   -- 'scheduled' | 'catchup' | 'retry' | 'manual'
    status             TEXT NOT NULL,   -- 'running' | 'succeeded' | 'partial' | 'failed' | 'cancelled'
    attempt            INTEGER DEFAULT 1,
    pid                INTEGER DEFAULT 0,
    cancel_requested   INTEGER DEFAULT 0,
    started_at         TEXT NOT NULL,
    finished_at        TEXT DEFAULT '',
    elapsed_sec        REAL DEFAULT 0,
    total_events       INTEGER DEFAULT 0,
    processed_events   INTEGER DEFAULT 0,
    pending_events     INTEGER DEFAULT 0,
    needs_human        INTEGER DEFAULT 0,
    reports_generated  INTEGER DEFAULT 0,
    claims_checked     INTEGER DEFAULT 0,
    claims_bad         INTEGER DEFAULT 0,
    sa_created         INTEGER DEFAULT 0,
    sa_merged          INTEGER DEFAULT 0,
    cleaned_files      INTEGER DEFAULT 0,
    is_outage          INTEGER DEFAULT 0,
    config_snapshot    TEXT DEFAULT '{}',
    error_msg          TEXT DEFAULT '',
    log_tail           TEXT DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_job_runs_date ON daily_job_runs (alert_date, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_job_runs_started ON daily_job_runs (started_at DESC);

CREATE TABLE IF NOT EXISTS scheduler_lock (
    lock_key    TEXT PRIMARY KEY,
    holder_id   TEXT NOT NULL,
    pid         INTEGER DEFAULT 0,
    job_id      TEXT DEFAULT '',
    lease_until REAL DEFAULT 0,
    updated_at  TEXT NOT NULL
);
"""


def now_beijing() -> datetime:
    return datetime.now(SHANGHAI_TZ)


def fmt_beijing(dt: datetime | None = None) -> str:
    return (dt or now_beijing()).strftime("%Y-%m-%d %H:%M:%S")


def default_scheduler_config() -> dict[str, Any]:
    return {
        "enabled": bool(getattr(config, "SCHED_ENABLED", False)),
        "run_time": str(getattr(config, "SCHED_RUN_TIME", "02:30")),
        "until_done": bool(getattr(config, "SCHED_UNTIL_DONE", True)),
        "verify_claims": bool(getattr(config, "SCHED_VERIFY_CLAIMS", True)),
        "batch_limit": int(getattr(config, "MAX_EVENTS_PER_RUN", 50)),
        "concurrency": int(getattr(config, "WORKER_CONCURRENCY", 4)),
        "until_done_max_minutes": int(getattr(config, "UNTIL_DONE_MAX_MINUTES", 240)),
        "severities": [],
        "categories": [],
        "graph_enabled": bool(getattr(config, "GRAPH_ENABLED", True)),
        "graph_min_score": int(getattr(config, "GRAPH_MIN_SCORE", 60)),
        "skip_preflight": bool(getattr(config, "SCHED_SKIP_PREFLIGHT", False)),
        "retry_on_outage": bool(getattr(config, "SCHED_RETRY_ON_OUTAGE", True)),
        "retry_interval_minutes": int(getattr(config, "SCHED_RETRY_INTERVAL_MINUTES", 30)),
        "max_retries": int(getattr(config, "SCHED_MAX_RETRIES", 4)),
        "catchup_enabled": bool(getattr(config, "SCHED_CATCHUP_ENABLED", True)),
        "catchup_days": int(getattr(config, "SCHED_CATCHUP_DAYS", 3)),
        "partition_by_date": bool(getattr(config, "REPORT_PARTITION_BY_DATE", True)),
        "auto_reload_index": bool(getattr(config, "SCHED_AUTO_RELOAD_INDEX", True)),
        "auto_sync_sa": bool(getattr(config, "SCHED_AUTO_SYNC_SA", True)),
        "sa_min_tier": str(getattr(config, "SCHED_SA_MIN_TIER", "P1")),
        "sa_max_new_tickets": int(getattr(config, "SCHED_SA_MAX_NEW_TICKETS", 12)),
        "retention_enabled": bool(getattr(config, "SCHED_RETENTION_ENABLED", False)),
        "report_retention_days": int(getattr(config, "SCHED_REPORT_RETENTION_DAYS", 90)),
        "state_retention_days": int(getattr(config, "SCHED_STATE_RETENTION_DAYS", 180)),
    }


def _clamp_int(val: Any, default: int, lo: int, hi: int) -> int:
    try:
        n = int(val)
    except (TypeError, ValueError):
        n = default
    return max(lo, min(hi, n))


def _as_bool(val: Any, default: bool) -> bool:
    if isinstance(val, bool):
        return val
    if val is None:
        return default
    if isinstance(val, (int, float)):
        return bool(val)
    s = str(val).strip().lower()
    if s in ("1", "true", "yes", "on"):
        return True
    if s in ("0", "false", "no", "off"):
        return False
    return default


def sanitize_scheduler_config(raw: dict[str, Any] | None, base: dict[str, Any] | None = None) -> dict[str, Any]:
    """校验并归一化前端传入的调度配置，非法时间格式直接抛 ValueError。"""
    merged = dict(base or default_scheduler_config())
    if not raw:
        return merged

    if "run_time" in raw and raw["run_time"] is not None:
        rt = str(raw["run_time"]).strip()
        if len(rt) == 4 and rt[1] == ":":
            rt = "0" + rt
        if not _TIME_RE.match(rt):
            raise ValueError(f"每日启动时间格式须为 HH:MM（00:00 ~ 23:59），当前为: {raw['run_time']}")
        merged["run_time"] = rt

    for bkey in (
        "enabled", "until_done", "verify_claims", "graph_enabled",
        "skip_preflight", "retry_on_outage", "catchup_enabled",
        "partition_by_date", "auto_reload_index", "auto_sync_sa",
        "retention_enabled",
    ):
        if bkey in raw:
            merged[bkey] = _as_bool(raw[bkey], merged[bkey])

    merged["batch_limit"] = _clamp_int(raw.get("batch_limit", merged["batch_limit"]), merged["batch_limit"], 1, 5000)
    merged["concurrency"] = _clamp_int(raw.get("concurrency", merged["concurrency"]), merged["concurrency"], 1, 32)
    merged["until_done_max_minutes"] = _clamp_int(
        raw.get("until_done_max_minutes", merged["until_done_max_minutes"]), merged["until_done_max_minutes"], 5, 1440
    )
    merged["graph_min_score"] = _clamp_int(
        raw.get("graph_min_score", merged["graph_min_score"]), merged["graph_min_score"], 0, 300
    )
    merged["retry_interval_minutes"] = _clamp_int(
        raw.get("retry_interval_minutes", merged["retry_interval_minutes"]), merged["retry_interval_minutes"], 1, 360
    )
    merged["max_retries"] = _clamp_int(raw.get("max_retries", merged["max_retries"]), merged["max_retries"], 0, 12)
    merged["catchup_days"] = _clamp_int(raw.get("catchup_days", merged["catchup_days"]), merged["catchup_days"], 1, 30)
    merged["sa_max_new_tickets"] = _clamp_int(
        raw.get("sa_max_new_tickets", merged["sa_max_new_tickets"]), merged["sa_max_new_tickets"], 1, 50
    )
    merged["report_retention_days"] = _clamp_int(
        raw.get("report_retention_days", merged["report_retention_days"]), merged["report_retention_days"], 7, 3650
    )
    merged["state_retention_days"] = _clamp_int(
        raw.get("state_retention_days", merged["state_retention_days"]), merged["state_retention_days"], 14, 3650
    )

    if "severities" in raw and isinstance(raw["severities"], (list, tuple)):
        sevs = [str(x).strip().upper() for x in raw["severities"] if str(x).strip()]
        merged["severities"] = [x for x in VALID_SEVERITIES if x in sevs]

    if "categories" in raw and isinstance(raw["categories"], (list, tuple)):
        cats = [str(x).strip().lower() for x in raw["categories"] if str(x).strip()]
        merged["categories"] = [x for x in VALID_CATEGORIES if x in cats]

    if "sa_min_tier" in raw and raw["sa_min_tier"] is not None:
        tier = str(raw["sa_min_tier"]).strip().upper()
        merged["sa_min_tier"] = "P0" if tier == "P0" else "P1"

    return merged


def build_orchestrator_argv(alert_date: str, cfg: dict[str, Any]) -> list[str]:
    """根据调度配置组装 `main_orchestrator.py` 的标准命令行参数列表。"""
    argv = [
        "--date", alert_date,
        "--limit", str(int(cfg["batch_limit"])),
        "--concurrency", str(int(cfg["concurrency"])),
        "--max-minutes", str(int(cfg["until_done_max_minutes"])),
        "--graph-min-score", str(int(cfg["graph_min_score"])),
    ]
    if cfg.get("until_done", True):
        argv.append("--until-done")
        if not cfg.get("verify_claims", True):
            argv.append("--skip-verify-claims")
    elif cfg.get("verify_claims", True):
        argv.append("--verify-claims")

    if cfg.get("skip_preflight", False):
        argv.append("--skip-preflight")
    if cfg.get("partition_by_date", True):
        argv.append("--partition-by-date")
    else:
        argv.append("--flat-output")
    if not cfg.get("graph_enabled", True):
        argv.append("--no-graph")
    if cfg.get("severities"):
        argv.extend(["--severity", ",".join(cfg["severities"])])
    if cfg.get("categories"):
        argv.extend(["--category", ",".join(cfg["categories"])])
    return argv


class DailyScheduler:
    """连续运行后台调度与批处理管理中心。"""

    LOCK_LEASE_SEC = 45.0

    def __init__(
        self,
        db_path: str | Path | None = None,
        report_dir: str | Path | None = None,
        *,
        on_index_reload: Callable[[], None] | None = None,
        sa_sync_fn: Callable[[str, str, int], dict[str, Any]] | None = None,
        preflight_fn: Callable[[], list[tuple[str, bool, str]]] | None = None,
        clock_fn: Callable[[], datetime] | None = None,
        command_builder: Callable[[str, dict[str, Any]], list[str]] | None = None,
    ):
        self.db_path = Path(db_path or config.STATE_DB)
        self.report_dir = Path(report_dir or config.REPORT_DIR)
        self.on_index_reload = on_index_reload
        self.sa_sync_fn = sa_sync_fn
        self.preflight_fn = preflight_fn or main_orchestrator.preflight
        self.clock_fn = clock_fn or now_beijing
        self.command_builder = command_builder
        self.holder_id = f"sched-{os.getpid()}-{uuid.uuid4().hex[:6]}"

        self._lock = threading.RLock()
        self._stop_evt = threading.Event()
        self._wake_evt = threading.Event()
        self._daemon_thread: threading.Thread | None = None
        self._worker_thread: threading.Thread | None = None
        self._active_proc: subprocess.Popen[str] | None = None
        self._last_preflight_cache: dict[str, Any] | None = None
        self._init_db()

    # ------------------------------------------------------------------
    # SQLite Helpers
    # ------------------------------------------------------------------
    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = main_orchestrator.connect_state(str(self.db_path))
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.executescript(SCHEDULER_SCHEMA)
        return conn

    def _init_db(self) -> None:
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT config_json FROM scheduler_config WHERE id = 1").fetchone()
            if not row:
                cfg = default_scheduler_config()
                conn.execute(
                    "INSERT INTO scheduler_config (id, config_json, updated_at) VALUES (1, ?, ?)",
                    (json.dumps(cfg, ensure_ascii=False), fmt_beijing(self.clock_fn())),
                )
                conn.commit()
        self._recover_stale_runs()

    def get_config(self) -> dict[str, Any]:
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT config_json, updated_at FROM scheduler_config WHERE id = 1").fetchone()
            if not row:
                return default_scheduler_config()
            try:
                loaded = json.loads(row["config_json"] or "{}")
            except ValueError:
                loaded = {}
            cfg = sanitize_scheduler_config(loaded)
            cfg["updated_at"] = row["updated_at"]
            return cfg

    def update_config(self, patch_data: dict[str, Any]) -> dict[str, Any]:
        current = self.get_config()
        current.pop("updated_at", None)
        cleaned = sanitize_scheduler_config(patch_data, base=current)
        ts = fmt_beijing(self.clock_fn())
        with closing(self._connect()) as conn:
            conn.execute(
                """INSERT INTO scheduler_config (id, config_json, updated_at)
                   VALUES (1, ?, ?)
                   ON CONFLICT(id) DO UPDATE SET config_json = excluded.config_json, updated_at = excluded.updated_at""",
                (json.dumps(cleaned, ensure_ascii=False), ts),
            )
            conn.commit()
        self._wake_evt.set()
        out = dict(cleaned)
        out["updated_at"] = ts
        return out

    # ------------------------------------------------------------------
    # Multi-Process Lease Lock & Orphan Recovery
    # ------------------------------------------------------------------
    def _try_acquire_runner_lock(self, job_id: str) -> bool:
        now_epoch = time.time()
        lease_until = now_epoch + self.LOCK_LEASE_SEC
        ts = fmt_beijing(self.clock_fn())
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT holder_id, lease_until FROM scheduler_lock WHERE lock_key = 'runner'").fetchone()
            if row and float(row["lease_until"] or 0) > now_epoch and row["holder_id"] != self.holder_id:
                conn.execute("ROLLBACK")
                return False
            conn.execute(
                """INSERT INTO scheduler_lock (lock_key, holder_id, pid, job_id, lease_until, updated_at)
                   VALUES ('runner', ?, ?, ?, ?, ?)
                   ON CONFLICT(lock_key) DO UPDATE SET
                     holder_id = excluded.holder_id,
                     pid = excluded.pid,
                     job_id = excluded.job_id,
                     lease_until = excluded.lease_until,
                     updated_at = excluded.updated_at""",
                (self.holder_id, os.getpid(), job_id, lease_until, ts),
            )
            conn.commit()
            return True

    def _renew_runner_lock(self, job_id: str) -> None:
        with closing(self._connect()) as conn:
            conn.execute(
                """UPDATE scheduler_lock SET lease_until = ?, updated_at = ?
                   WHERE lock_key = 'runner' AND holder_id = ? AND job_id = ?""",
                (time.time() + self.LOCK_LEASE_SEC, fmt_beijing(self.clock_fn()), self.holder_id, job_id),
            )
            conn.commit()

    def _release_runner_lock(self, job_id: str) -> None:
        with closing(self._connect()) as conn:
            conn.execute(
                "DELETE FROM scheduler_lock WHERE lock_key = 'runner' AND holder_id = ? AND job_id = ?",
                (self.holder_id, job_id),
            )
            conn.commit()

    def _release_event_leases(self, conn: sqlite3.Connection, alert_date: str) -> int:
        cur = conn.execute(
            """UPDATE daily_events
               SET state = 'pending', lease_until = NULL, worker = NULL
               WHERE alert_date = ? AND state = 'running'""",
            (alert_date,),
        )
        return cur.rowcount

    def _recover_stale_runs(self) -> int:
        now_epoch = time.time()
        ts = fmt_beijing(self.clock_fn())
        with closing(self._connect()) as conn:
            lock_row = conn.execute("SELECT job_id, lease_until FROM scheduler_lock WHERE lock_key = 'runner'").fetchone()
            active_locked_job = (
                str(lock_row["job_id"])
                if (lock_row and float(lock_row["lease_until"] or 0) > now_epoch)
                else ""
            )
            stale_rows = conn.execute(
                "SELECT job_id, alert_date FROM daily_job_runs WHERE status = 'running'"
            ).fetchall()
            recovered = 0
            for r in stale_rows:
                if r["job_id"] == active_locked_job:
                    continue
                self._release_event_leases(conn, r["alert_date"])
                conn.execute(
                    """UPDATE daily_job_runs
                       SET status = 'failed', finished_at = ?, error_msg = '守护进程重启或租约过期，未完成事件已退回待处理队列'
                       WHERE job_id = ?""",
                    (ts, r["job_id"]),
                )
                recovered += 1
            if recovered:
                conn.commit()
            return recovered

    # ------------------------------------------------------------------
    # Schedule Timing & Candidate Dates
    # ------------------------------------------------------------------
    def compute_schedule_timing(self, cfg: dict[str, Any] | None = None) -> dict[str, Any]:
        cfg = cfg or self.get_config()
        now_dt = self.clock_fn()
        hh, mm = (int(x) for x in cfg["run_time"].split(":"))
        today_trigger = datetime.combine(now_dt.date(), dt_time(hh, mm, 0), tzinfo=SHANGHAI_TZ)
        yesterday_str = (now_dt.date() - timedelta(days=1)).isoformat()

        yesterday_done = self._is_day_satisfied(yesterday_str, cfg)
        if now_dt < today_trigger:
            next_dt = today_trigger
        elif not yesterday_done and self._can_auto_attempt_day(yesterday_str, cfg, now_dt) == "ready":
            next_dt = now_dt
        else:
            retry_dt = self._next_retry_datetime(yesterday_str, cfg, now_dt)
            next_dt = retry_dt if retry_dt is not None else (today_trigger + timedelta(days=1))

        countdown = max(0, int((next_dt - now_dt).total_seconds()))
        return {
            "now_beijing": fmt_beijing(now_dt),
            "yesterday": yesterday_str,
            "today_trigger_at": fmt_beijing(today_trigger),
            "past_today_trigger": now_dt >= today_trigger,
            "next_run_at": fmt_beijing(next_dt) if cfg.get("enabled") else "",
            "countdown_sec": countdown if cfg.get("enabled") else None,
            "yesterday_satisfied": yesterday_done,
            "pending_catchup_dates": self.list_pending_catchup_dates(cfg, now_dt),
        }

    def _day_event_counts(self, conn: sqlite3.Connection, alert_date: str, cfg: dict[str, Any]) -> dict[str, int]:
        row = conn.execute(
            """SELECT count(*) AS total,
                      sum(CASE WHEN state = 'done' THEN 1 ELSE 0 END) AS done,
                      sum(CASE WHEN state = 'pending' THEN 1 ELSE 0 END) AS pending,
                      sum(CASE WHEN state = 'running' THEN 1 ELSE 0 END) AS running,
                      sum(CASE WHEN state = 'needs_human' THEN 1 ELSE 0 END) AS needs_human
               FROM daily_events WHERE alert_date = ?""",
            (alert_date,),
        ).fetchone()
        scoped_where = ["alert_date = ?", "state = 'pending'"]
        params: list[Any] = [alert_date]
        if cfg.get("severities"):
            sevs = cfg["severities"]
            scoped_where.append(f"upper(coalesce(severity, '')) IN ({','.join('?' for _ in sevs)})")
            params.extend(sevs)
        if cfg.get("categories"):
            cats = cfg["categories"]
            scoped_where.append(f"coalesce(category, 'other') IN ({','.join('?' for _ in cats)})")
            params.extend(cats)
        scoped_pending = conn.execute(
            f"SELECT count(*) FROM daily_events WHERE {' AND '.join(scoped_where)}",
            params,
        ).fetchone()[0]
        return {
            "total": int(row["total"] or 0),
            "done": int(row["done"] or 0),
            "pending": int(row["pending"] or 0),
            "scoped_pending": int(scoped_pending or 0),
            "running": int(row["running"] or 0),
            "needs_human": int(row["needs_human"] or 0),
        }

    def _is_day_satisfied(self, alert_date: str, cfg: dict[str, Any]) -> bool:
        with closing(self._connect()) as conn:
            ok_run = conn.execute(
                """SELECT 1 FROM daily_job_runs
                   WHERE alert_date = ? AND status IN ('succeeded', 'partial')
                   LIMIT 1""",
                (alert_date,),
            ).fetchone()
            counts = self._day_event_counts(conn, alert_date, cfg)
            if ok_run is not None:
                if not cfg.get("until_done", True) or counts["scoped_pending"] == 0:
                    return True
            if counts["total"] > 0 and counts["scoped_pending"] == 0 and counts["running"] == 0:
                return True
            return False

    def _next_retry_datetime(self, alert_date: str, cfg: dict[str, Any], now_dt: datetime) -> datetime | None:
        if not cfg.get("retry_on_outage", True) or int(cfg.get("max_retries", 0)) <= 0:
            return None
        today_prefix = now_dt.strftime("%Y-%m-%d")
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """SELECT status, is_outage, finished_at FROM daily_job_runs
                   WHERE alert_date = ? AND trigger_type IN ('scheduled', 'catchup', 'retry')
                     AND started_at >= ?
                   ORDER BY started_at DESC""",
                (alert_date, today_prefix + " 00:00:00"),
            ).fetchall()
        if not rows:
            return None
        latest = rows[0]
        if latest["status"] != "failed" or not int(latest["is_outage"] or 0):
            return None
        failures_today = sum(1 for r in rows if r["status"] == "failed")
        if failures_today > int(cfg["max_retries"]):
            return None
        try:
            fin_dt = datetime.strptime(latest["finished_at"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=SHANGHAI_TZ)
        except ValueError:
            return None
        return fin_dt + timedelta(minutes=int(cfg["retry_interval_minutes"]))

    def _can_auto_attempt_day(self, alert_date: str, cfg: dict[str, Any], now_dt: datetime) -> str:
        """返回 'ready' | 'done' | 'wait_retry' | 'exhausted'。"""
        if self._is_day_satisfied(alert_date, cfg):
            return "done"
        today_prefix = now_dt.strftime("%Y-%m-%d")
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """SELECT status, is_outage, finished_at FROM daily_job_runs
                   WHERE alert_date = ? AND trigger_type IN ('scheduled', 'catchup', 'retry')
                     AND started_at >= ?
                   ORDER BY started_at DESC""",
                (alert_date, today_prefix + " 00:00:00"),
            ).fetchall()
        if not rows:
            return "ready"
        latest = rows[0]
        if latest["status"] == "cancelled":
            return "exhausted"
        if latest["status"] == "failed":
            if not int(latest["is_outage"] or 0) or not cfg.get("retry_on_outage", True):
                return "exhausted"
            failures_today = sum(1 for r in rows if r["status"] == "failed")
            if failures_today > int(cfg.get("max_retries", 0)):
                return "exhausted"
            retry_at = self._next_retry_datetime(alert_date, cfg, now_dt)
            if retry_at and now_dt < retry_at:
                return "wait_retry"
            return "ready"
        return "done"

    def list_pending_catchup_dates(self, cfg: dict[str, Any] | None = None, now_dt: datetime | None = None) -> list[str]:
        cfg = cfg or self.get_config()
        now_dt = now_dt or self.clock_fn()
        span = int(cfg["catchup_days"]) if cfg.get("catchup_enabled", True) else 1
        out: list[str] = []
        for delta in range(span, 0, -1):
            d_str = (now_dt.date() - timedelta(days=delta)).isoformat()
            if not self._is_day_satisfied(d_str, cfg):
                out.append(d_str)
        return out

    # ------------------------------------------------------------------
    # Preflight Probe
    # ------------------------------------------------------------------
    def run_preflight_probe(self) -> dict[str, Any]:
        t0 = time.monotonic()
        problems = self.preflight_fn()
        failed_map = {name: (req, detail) for name, req, detail in problems}
        items = []
        for name, req in (
            ("日志库 ClickHouse", True),
            ("认证库 MariaDB", True),
            ("设备库 ClickHouse(netdev)", False),
        ):
            if not config.DEVICE_DB and "netdev" in name:
                items.append({"name": name, "required": False, "ok": False, "detail": "DEVICE_DB 已禁用"})
                continue
            if name in failed_map:
                items.append({"name": name, "required": req, "ok": False, "detail": failed_map[name][1]})
            else:
                items.append({"name": name, "required": req, "ok": True, "detail": "连接探活正常"})
        fatal = [x for x in items if x["required"] and not x["ok"]]
        res = {
            "ok": len(fatal) == 0,
            "checked_at": fmt_beijing(self.clock_fn()),
            "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
            "fatal_count": len(fatal),
            "items": items,
        }
        self._last_preflight_cache = res
        return res

    # ------------------------------------------------------------------
    # Job Execution (Manual & Automated)
    # ------------------------------------------------------------------
    def get_running_job(self) -> dict[str, Any] | None:
        self._recover_stale_runs()
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM daily_job_runs WHERE status = 'running' ORDER BY started_at DESC LIMIT 1"
            ).fetchone()
            if not row:
                return None
            job = dict(row)
            cfg = self.get_config()
            job["live_counts"] = self._day_event_counts(conn, job["alert_date"], cfg)
            return job

    def trigger_run(
        self,
        alert_date: str | None = None,
        *,
        trigger_type: str = "manual",
        override_cfg: dict[str, Any] | None = None,
        blocking: bool = False,
    ) -> dict[str, Any]:
        cfg = self.get_config()
        cfg.pop("updated_at", None)
        if override_cfg:
            cfg = sanitize_scheduler_config(override_cfg, base=cfg)

        target_day = attack_chain.normalize_alert_date(
            alert_date or (self.clock_fn().date() - timedelta(days=1)).isoformat()
        )
        if not target_day:
            return {"ok": False, "error": f"无效的告警日期: {alert_date}"}

        running = self.get_running_job()
        if running:
            return {
                "ok": False,
                "error": f"当前已有任务正在运行（日期 {running['alert_date']}，任务 {running['job_id']}）",
                "running_job": running,
            }

        job_id = f"JOB-{target_day.replace('-', '')}-{self.clock_fn():%H%M%S}-{uuid.uuid4().hex[:4].upper()}"
        if not self._try_acquire_runner_lock(job_id):
            return {"ok": False, "error": "另一进程正持有批处理执行锁，请稍后重试"}

        today_prefix = self.clock_fn().strftime("%Y-%m-%d")
        with closing(self._connect()) as conn:
            prev_attempts = conn.execute(
                "SELECT count(*) FROM daily_job_runs WHERE alert_date = ? AND started_at >= ?",
                (target_day, today_prefix + " 00:00:00"),
            ).fetchone()[0]
            attempt_no = int(prev_attempts or 0) + 1
            conn.execute(
                """INSERT INTO daily_job_runs
                     (job_id, alert_date, trigger_type, status, attempt, pid, started_at, config_snapshot)
                   VALUES (?, ?, ?, 'running', ?, ?, ?, ?)""",
                (
                    job_id,
                    target_day,
                    trigger_type,
                    attempt_no,
                    os.getpid(),
                    fmt_beijing(self.clock_fn()),
                    json.dumps(cfg, ensure_ascii=False),
                ),
            )
            conn.commit()

        if blocking:
            self._execute_job(job_id, target_day, trigger_type, cfg)
            return {"ok": True, "job_id": job_id, "alert_date": target_day, "job": self.get_job(job_id)}

        th = threading.Thread(
            target=self._execute_job,
            args=(job_id, target_day, trigger_type, cfg),
            name=f"daily-job-{target_day}",
            daemon=True,
        )
        self._worker_thread = th
        th.start()
        return {"ok": True, "job_id": job_id, "alert_date": target_day, "status": "running"}

    def request_cancel(self, job_id: str | None = None) -> dict[str, Any]:
        with closing(self._connect()) as conn:
            if job_id:
                row = conn.execute(
                    "SELECT job_id, alert_date, status FROM daily_job_runs WHERE job_id = ?",
                    (job_id,),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT job_id, alert_date, status FROM daily_job_runs WHERE status = 'running' ORDER BY started_at DESC LIMIT 1"
                ).fetchone()
            if not row or row["status"] != "running":
                return {"ok": False, "error": "当前没有正在运行的批处理任务"}
            target_id = row["job_id"]
            conn.execute("UPDATE daily_job_runs SET cancel_requested = 1 WHERE job_id = ?", (target_id,))
            conn.commit()

        with self._lock:
            proc = self._active_proc
            if proc is not None and proc.poll() is None:
                try:
                    proc.terminate()
                except OSError:
                    pass
        return {"ok": True, "job_id": target_id, "message": "已下达终止信号，正在回收未完成任务租约"}

    def _is_cancel_requested(self, job_id: str) -> bool:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT cancel_requested FROM daily_job_runs WHERE job_id = ?",
                (job_id,),
            ).fetchone()
            return bool(row and int(row["cancel_requested"] or 0))

    def _execute_job(self, job_id: str, alert_date: str, trigger_type: str, cfg: dict[str, Any]) -> None:
        t0 = time.monotonic()
        log_lines: collections.deque[str] = collections.deque(maxlen=160)

        def append_log(line: str) -> None:
            log_lines.append(line.rstrip("\r\n"))

        def flush_progress(extra_fields: dict[str, Any] | None = None) -> None:
            self._renew_runner_lock(job_id)
            with closing(self._connect()) as conn:
                counts = self._day_event_counts(conn, alert_date, cfg)
                fields: dict[str, Any] = {
                    "total_events": counts["total"],
                    "processed_events": counts["done"],
                    "pending_events": counts["pending"],
                    "needs_human": counts["needs_human"],
                    "elapsed_sec": round(time.monotonic() - t0, 1),
                    "log_tail": "\n".join(log_lines),
                }
                if extra_fields:
                    fields.update(extra_fields)
                cols = ", ".join(f"{k} = ?" for k in fields)
                conn.execute(f"UPDATE daily_job_runs SET {cols} WHERE job_id = ?", (*fields.values(), job_id))
                conn.commit()

        try:
            append_log(f"[{fmt_beijing(self.clock_fn())}] 启动批处理任务 {job_id}（目标告警日={alert_date}，触发方式={trigger_type}）")
            if not cfg.get("skip_preflight", False):
                probe = self.run_preflight_probe()
                if not probe["ok"]:
                    bad_desc = "；".join(f"{x['name']}: {x['detail']}" for x in probe["items"] if x["required"] and not x["ok"])
                    append_log(f"[×] 启动前必需数据源探活未通过：{bad_desc}")
                    flush_progress({
                        "status": "failed",
                        "is_outage": 1,
                        "finished_at": fmt_beijing(self.clock_fn()),
                        "error_msg": f"数据源探活失败：{bad_desc}",
                    })
                    return
                append_log("[√] 启动前必需数据源探活通过")

            if self.command_builder is not None:
                cmd = self.command_builder(alert_date, cfg)
            else:
                script_path = Path(__file__).resolve().parent / "main_orchestrator.py"
                cmd = [sys.executable, "-u", str(script_path), *build_orchestrator_argv(alert_date, cfg)]

            env = os.environ.copy()
            env["STATE_DB"] = str(self.db_path.resolve())
            env["REPORT_DIR"] = str(self.report_dir.resolve())
            env["PYTHONIOENCODING"] = "utf-8"

            append_log(f"[*] 执行命令: {' '.join(cmd)}")
            flush_progress()

            proc = subprocess.Popen(
                cmd,
                cwd=str(Path(__file__).resolve().parent),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
            with self._lock:
                self._active_proc = proc

            flush_Progress_pid = {"pid": proc.pid}
            flush_progress(flush_Progress_pid)

            reader_done = threading.Event()

            def _read_stdout() -> None:
                try:
                    assert proc.stdout is not None
                    for raw_line in proc.stdout:
                        append_log(raw_line)
                finally:
                    reader_done.set()

            rd_thread = threading.Thread(target=_read_stdout, name=f"log-{job_id}", daemon=True)
            rd_thread.start()

            cancelled = False
            last_flush = time.monotonic()
            while proc.poll() is None:
                if self._stop_evt.is_set() or self._is_cancel_requested(job_id):
                    cancelled = True
                    append_log("[!] 收到任务终止指令，正在停止子进程并回收租约…")
                    try:
                        proc.terminate()
                        proc.wait(timeout=5)
                    except Exception:  # noqa: BLE001
                        try:
                            proc.kill()
                        except Exception:  # noqa: BLE001
                            pass
                    break
                if time.monotonic() - last_flush >= 2.5:
                    flush_progress()
                    last_flush = time.monotonic()
                time.sleep(0.4)

            reader_done.wait(timeout=3.0)
            rc = proc.returncode if proc.returncode is not None else -1
            with self._lock:
                self._active_proc = None

            if cancelled or self._is_cancel_requested(job_id):
                with closing(self._connect()) as conn:
                    released = self._release_event_leases(conn, alert_date)
                    conn.commit()
                append_log(f"[!] 任务已人工终止，已释放 {released} 条运行中事件回待处理队列。")
                flush_progress({
                    "status": "cancelled",
                    "finished_at": fmt_beijing(self.clock_fn()),
                    "error_msg": "人工终止运行",
                })
                return

            full_log_text = "\n".join(log_lines)
            claims_checked, claims_bad = 0, 0
            m_claim = re.findall(r"认领复核：(\d+)\s*条，成立\s*\d+，不成立\s*(\d+)", full_log_text)
            if m_claim:
                claims_checked = int(m_claim[-1][0])
                claims_bad = int(m_claim[-1][1])

            outage_hit = (
                "数据源不可用" in full_log_text
                or "判定为数据源中断" in full_log_text
                or main_orchestrator._looks_like_outage(full_log_text)
            )
            rep_cnt = self._count_day_reports(alert_date)
            with closing(self._connect()) as conn:
                counts = self._day_event_counts(conn, alert_date, cfg)

            if rc != 0 and outage_hit:
                append_log(f"[×] 子进程因数据源中断退出 (rc={rc})")
                flush_progress({
                    "status": "failed",
                    "is_outage": 1,
                    "reports_generated": rep_cnt,
                    "claims_checked": claims_checked,
                    "claims_bad": claims_bad,
                    "finished_at": fmt_beijing(self.clock_fn()),
                    "error_msg": f"数据源中断或探活失败 (exit={rc})",
                })
                return
            if rc not in (0, 1):
                append_log(f"[×] 子进程异常退出 (rc={rc})")
                flush_progress({
                    "status": "failed",
                    "is_outage": 1 if outage_hit else 0,
                    "reports_generated": rep_cnt,
                    "claims_checked": claims_checked,
                    "claims_bad": claims_bad,
                    "finished_at": fmt_beijing(self.clock_fn()),
                    "error_msg": f"批处理异常退出 (exit={rc})",
                })
                return

            # Post-Batch Hook 1: Reload Index
            if cfg.get("auto_reload_index", True) and self.on_index_reload is not None:
                try:
                    self.on_index_reload()
                    append_log("[√] 已自动刷新前端态势与报告检索索引")
                except Exception as exc:  # noqa: BLE001
                    append_log(f"[!] 刷新平台索引异常: {exc}")

            # Post-Batch Hook 2: Incremental Sync to Super-Agent
            sa_created, sa_merged = 0, 0
            if cfg.get("auto_sync_sa", True) and self.sa_sync_fn is not None:
                try:
                    sa_res = self.sa_sync_fn(
                        alert_date,
                        str(cfg.get("sa_min_tier", "P1")),
                        int(cfg.get("sa_max_new_tickets", 12)),
                    )
                    sa_created = int(sa_res.get("created") or 0)
                    sa_merged = int(sa_res.get("merged_existing") or 0)
                    append_log(
                        f"[√] Super-Agent 增量同步完成：新建高危工单 {sa_created} 个，跨日并入既有实体工单 {sa_merged} 个"
                    )
                except Exception as exc:  # noqa: BLE001
                    append_log(f"[!] Super-Agent 增量同步异常: {exc}")

            # Post-Batch Hook 3: Retention Cleanup (when enabled)
            cleaned_files = 0
            if cfg.get("retention_enabled", False):
                try:
                    ret_res = self.apply_retention(
                        report_retention_days=int(cfg["report_retention_days"]),
                        state_retention_days=int(cfg["state_retention_days"]),
                    )
                    cleaned_files = int(ret_res.get("deleted_report_files") or 0)
                    if cleaned_files or ret_res.get("deleted_event_rows"):
                        append_log(
                            f"[√] 保留期自动治理：清理超期报告文件 {cleaned_files} 个、历史状态行 {ret_res.get('deleted_event_rows', 0)} 条"
                        )
                        if cfg.get("auto_reload_index", True) and self.on_index_reload is not None:
                            self.on_index_reload()
                except Exception as exc:  # noqa: BLE001
                    append_log(f"[!] 保留期清理异常: {exc}")

            final_status = "succeeded" if (counts["scoped_pending"] == 0 or not cfg.get("until_done", True)) else "partial"
            append_log(
                f"[√] 任务完成 ({final_status})：总事件 {counts['total']}，已处理 {counts['done']}，剩余待处理 {counts['pending']}，报告 {rep_cnt} 份"
            )
            flush_progress({
                "status": final_status,
                "reports_generated": rep_cnt,
                "claims_checked": claims_checked,
                "claims_bad": claims_bad,
                "sa_created": sa_created,
                "sa_merged": sa_merged,
                "cleaned_files": cleaned_files,
                "finished_at": fmt_beijing(self.clock_fn()),
                "error_msg": "" if final_status == "succeeded" else f"达到单次预算上限，尚余 {counts['scoped_pending']} 条待处理",
            })
        except Exception as exc:  # noqa: BLE001
            append_log(f"[×] 调度执行器未捕获异常: {type(exc).__name__}: {exc}")
            flush_progress({
                "status": "failed",
                "is_outage": 1 if main_orchestrator._looks_like_outage(exc) else 0,
                "finished_at": fmt_beijing(self.clock_fn()),
                "error_msg": f"{type(exc).__name__}: {exc}",
            })
        finally:
            with self._lock:
                self._active_proc = None
            self._release_runner_lock(job_id)

    def _count_day_reports(self, alert_date: str) -> int:
        cnt = 0
        day_dir = self.report_dir / alert_date
        if day_dir.is_dir():
            cnt += sum(1 for _ in day_dir.rglob("*.md.json"))
        with closing(self._connect()) as conn:
            db_cnt = conn.execute(
                """SELECT count(DISTINCT report_path) FROM daily_events
                   WHERE alert_date = ? AND report_path IS NOT NULL AND report_path != ''""",
                (alert_date,),
            ).fetchone()[0]
        return max(cnt, int(db_cnt or 0))

    # ------------------------------------------------------------------
    # Background Daemon Loop
    # ------------------------------------------------------------------
    def start_daemon(self, poll_seconds: float = 15.0) -> None:
        with self._lock:
            if self._daemon_thread is not None and self._daemon_thread.is_alive():
                return
            self._stop_evt.clear()
            th = threading.Thread(
                target=self._daemon_loop,
                args=(poll_seconds,),
                name="daily-scheduler-daemon",
                daemon=True,
            )
            self._daemon_thread = th
            th.start()

    def stop_daemon(self) -> None:
        self._stop_evt.set()
        self._wake_evt.set()

    def tick_once(self) -> dict[str, Any]:
        """单步巡检一次：供守护线程周期调用，也便于单元测试确定性验证自动触发与回补。"""
        cfg = self.get_config()
        if not cfg.get("enabled", False):
            return {"triggered": False, "reason": "disabled"}
        if self.get_running_job() is not None:
            return {"triggered": False, "reason": "already_running"}

        now_dt = self.clock_fn()
        hh, mm = (int(x) for x in cfg["run_time"].split(":"))
        today_trigger = datetime.combine(now_dt.date(), dt_time(hh, mm, 0), tzinfo=SHANGHAI_TZ)
        if now_dt < today_trigger:
            return {"triggered": False, "reason": "before_run_time"}

        yesterday_str = (now_dt.date() - timedelta(days=1)).isoformat()
        span = int(cfg["catchup_days"]) if cfg.get("catchup_enabled", True) else 1
        for delta in range(span, 0, -1):
            cand_day = (now_dt.date() - timedelta(days=delta)).isoformat()
            decision = self._can_auto_attempt_day(cand_day, cfg, now_dt)
            if decision != "ready":
                continue
            with closing(self._connect()) as conn:
                had_fail_today = conn.execute(
                    """SELECT count(*) FROM daily_job_runs
                       WHERE alert_date = ? AND started_at >= ? AND status = 'failed'""",
                    (cand_day, now_dt.strftime("%Y-%m-%d") + " 00:00:00"),
                ).fetchone()[0]
            if had_fail_today:
                trig = "retry"
            elif cand_day < yesterday_str:
                trig = "catchup"
            else:
                trig = "scheduled"
            res = self.trigger_run(cand_day, trigger_type=trig)
            if res.get("ok"):
                return {"triggered": True, "alert_date": cand_day, "trigger_type": trig, "job_id": res["job_id"]}
        return {"triggered": False, "reason": "nothing_due"}

    def _daemon_loop(self, poll_seconds: float) -> None:
        while not self._stop_evt.is_set():
            try:
                self.tick_once()
            except Exception:  # noqa: BLE001
                pass
            self._wake_evt.wait(timeout=poll_seconds)
            self._wake_evt.clear()

    # ------------------------------------------------------------------
    # Retention Governance (Preview & Execute)
    # ------------------------------------------------------------------
    def _protected_report_paths(self) -> set[str]:
        """提取所有未结单 Super-Agent 工单关联的报告及其附属证据 (.md.json/.png/.mmd/FINAL_REPORT_*)，清理时整套豁免。"""
        protected: set[str] = set()
        sa_db = self.db_path.parent / "super_agent.db"
        if not sa_db.is_file():
            return protected
        try:
            with closing(sqlite3.connect(sa_db.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
                for (lr,) in conn.execute(
                    "SELECT linked_report FROM sa_tickets WHERE status != 'resolved' AND linked_report != ''"
                ):
                    s = str(lr or "").strip().replace("\\", "/")
                    if not s:
                        continue
                    p = Path(s)
                    stem = p.stem
                    parent_prefix = (s.rsplit("/", 1)[0] + "/") if "/" in s else ""
                    variants = (
                        p.name,
                        p.name + ".json",
                        f"{stem}.png",
                        f"{stem}.mmd",
                        f"FINAL_REPORT_{p.name}",
                    )
                    for v in variants:
                        protected.add(v)
                        if parent_prefix:
                            protected.add(parent_prefix + v)
        except sqlite3.Error:
            pass
        return protected

    def _scan_expired_reports(self, report_retention_days: int) -> tuple[str, list[Path], list[Path], int]:
        now_d = self.clock_fn().date()
        cutoff_day = (now_d - timedelta(days=max(7, int(report_retention_days)))).isoformat()
        protected = self._protected_report_paths()
        files_to_delete: list[Path] = []
        dirs_to_prune: list[Path] = []
        total_bytes = 0

        if not self.report_dir.is_dir():
            return cutoff_day, files_to_delete, dirs_to_prune, total_bytes

        batch_dates: dict[str, str] = {}
        if self.db_path.is_file():
            with closing(self._connect()) as conn:
                batch_dates = attack_chain.report_batch_dates(conn)

        # 1. 按日分目录归档子目录: behavior_report/YYYY-MM-DD/
        for child in sorted(self.report_dir.iterdir()):
            if not child.is_dir() or child.name.startswith(("_", ".")):
                continue
            day_name = attack_chain.normalize_alert_date(child.name)
            if day_name and day_name < cutoff_day:
                has_protected = False
                for f in child.rglob("*"):
                    if not f.is_file():
                        continue
                    rel = f.resolve().relative_to(self.report_dir.resolve()).as_posix()
                    if rel in protected or f.name in protected:
                        has_protected = True
                        continue
                    files_to_delete.append(f)
                    try:
                        total_bytes += f.stat().st_size
                    except OSError:
                        pass
                if not has_protected:
                    dirs_to_prune.append(child)

        # 2. 兼容老式平铺目录: behavior_report/<kind>/*.md.json
        for kind in ("inbound", "outbound", "device_only", "unresolved", "exhausted"):
            kdir = self.report_dir / kind
            if not kdir.is_dir():
                continue
            for side in sorted(kdir.glob("*.md.json")):
                try:
                    ev = json.loads(side.read_text(encoding="utf-8-sig"))
                except (OSError, ValueError):
                    continue
                md_p = Path(str(side)[:-5])
                r_day = attack_chain.report_alert_date(ev, md_p, batch_dates)
                if not r_day or r_day >= cutoff_day:
                    continue
                rel = md_p.resolve().relative_to(self.report_dir.resolve()).as_posix() if md_p.exists() else md_p.name
                if rel in protected or md_p.name in protected:
                    continue
                family = [
                    side,
                    md_p,
                    md_p.with_name(md_p.stem + ".png"),
                    md_p.with_name(md_p.stem + ".mmd"),
                    md_p.with_name("FINAL_REPORT_" + md_p.name),
                ]
                for fp in family:
                    if fp.is_file():
                        files_to_delete.append(fp)
                        try:
                            total_bytes += fp.stat().st_size
                        except OSError:
                            pass

        return cutoff_day, files_to_delete, dirs_to_prune, total_bytes

    def preview_retention(
        self,
        report_retention_days: int | None = None,
        state_retention_days: int | None = None,
    ) -> dict[str, Any]:
        cfg = self.get_config()
        r_days = int(report_retention_days or cfg["report_retention_days"])
        s_days = int(state_retention_days or cfg["state_retention_days"])
        rep_cutoff, rep_files, rep_dirs, rep_bytes = self._scan_expired_reports(r_days)
        state_cutoff = (self.clock_fn().date() - timedelta(days=max(14, s_days))).isoformat()

        with closing(self._connect()) as conn:
            ev_rows = conn.execute(
                """SELECT count(*) FROM daily_events
                   WHERE alert_date < ? AND state NOT IN ('running', 'needs_human')""",
                (state_cutoff,),
            ).fetchone()[0]
            acct_rows = conn.execute(
                "SELECT count(*) FROM account_reports WHERE alert_date < ?",
                (state_cutoff,),
            ).fetchone()[0]
            job_rows = conn.execute(
                "SELECT count(*) FROM daily_job_runs WHERE alert_date < ? AND status != 'running'",
                (state_cutoff,),
            ).fetchone()[0]

        return {
            "report_retention_days": r_days,
            "report_cutoff_date": rep_cutoff,
            "expired_report_files": len(rep_files),
            "expired_report_dirs": len(rep_dirs),
            "expired_report_bytes": rep_bytes,
            "state_retention_days": s_days,
            "state_cutoff_date": state_cutoff,
            "expired_event_rows": int(ev_rows or 0),
            "expired_account_rows": int(acct_rows or 0),
            "expired_job_rows": int(job_rows or 0),
        }

    def apply_retention(
        self,
        report_retention_days: int | None = None,
        state_retention_days: int | None = None,
    ) -> dict[str, Any]:
        cfg = self.get_config()
        r_days = int(report_retention_days or cfg["report_retention_days"])
        s_days = int(state_retention_days or cfg["state_retention_days"])
        rep_cutoff, rep_files, rep_dirs, rep_bytes = self._scan_expired_reports(r_days)
        state_cutoff = (self.clock_fn().date() - timedelta(days=max(14, s_days))).isoformat()

        deleted_files = 0
        for fp in rep_files:
            try:
                fp.unlink(missing_ok=True)
                deleted_files += 1
            except OSError:
                pass
        for dp in rep_dirs:
            shutil.rmtree(dp, ignore_errors=True)

        with closing(self._connect()) as conn:
            ev_del = conn.execute(
                """DELETE FROM daily_events
                   WHERE alert_date < ? AND state NOT IN ('running', 'needs_human')""",
                (state_cutoff,),
            ).rowcount
            acct_del = conn.execute(
                "DELETE FROM account_reports WHERE alert_date < ?",
                (state_cutoff,),
            ).rowcount
            job_del = conn.execute(
                "DELETE FROM daily_job_runs WHERE alert_date < ? AND status != 'running'",
                (state_cutoff,),
            ).rowcount
            conn.execute("DELETE FROM run_metrics WHERE ts < ?", (state_cutoff + " 00:00:00",))
            conn.commit()

        return {
            "ok": True,
            "report_cutoff_date": rep_cutoff,
            "state_cutoff_date": state_cutoff,
            "deleted_report_files": deleted_files,
            "freed_bytes": rep_bytes,
            "deleted_event_rows": int(ev_del or 0),
            "deleted_account_rows": int(acct_del or 0),
            "deleted_job_rows": int(job_del or 0),
        }

    # ------------------------------------------------------------------
    # Query State & History for Frontend API
    # ------------------------------------------------------------------
    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT * FROM daily_job_runs WHERE job_id = ?", (job_id,)).fetchone()
            return dict(row) if row else None

    def list_runs(self, limit: int = 25) -> list[dict[str, Any]]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """SELECT job_id, alert_date, trigger_type, status, attempt, pid,
                          started_at, finished_at, elapsed_sec, total_events,
                          processed_events, pending_events, needs_human,
                          reports_generated, claims_checked, claims_bad,
                          sa_created, sa_merged, cleaned_files, is_outage, error_msg
                   FROM daily_job_runs
                   ORDER BY started_at DESC LIMIT ?""",
                (max(1, min(200, int(limit))),),
            ).fetchall()
            return [dict(r) for r in rows]

    def archive_overview(self) -> dict[str, Any]:
        date_dirs = 0
        flat_reports = 0
        partitioned_reports = 0
        if self.report_dir.is_dir():
            for child in self.report_dir.iterdir():
                if not child.is_dir() or child.name.startswith(("_", ".")):
                    continue
                if attack_chain.normalize_alert_date(child.name):
                    date_dirs += 1
                    partitioned_reports += sum(1 for _ in child.rglob("*.md.json"))
                else:
                    flat_reports += sum(1 for _ in child.glob("*.md.json"))
        with closing(self._connect()) as conn:
            distinct_days = [
                r[0]
                for r in conn.execute(
                    "SELECT DISTINCT alert_date FROM daily_events ORDER BY alert_date DESC LIMIT 60"
                ).fetchall()
                if r[0]
            ]
        return {
            "date_dirs": date_dirs,
            "partitioned_reports": partitioned_reports,
            "flat_reports": flat_reports,
            "total_reports_on_disk": partitioned_reports + flat_reports,
            "db_dates": distinct_days,
            "latest_completed_date": distinct_days[0] if distinct_days else "",
        }

    def get_full_state(self, include_live_preflight: bool = False) -> dict[str, Any]:
        cfg = self.get_config()
        timing = self.compute_schedule_timing(cfg)
        running = self.get_running_job()
        with closing(self._connect()) as conn:
            yesterday_counts = self._day_event_counts(conn, timing["yesterday"], cfg)
            latest_yesterday_run = conn.execute(
                "SELECT * FROM daily_job_runs WHERE alert_date = ? ORDER BY started_at DESC LIMIT 1",
                (timing["yesterday"],),
            ).fetchone()
        preflight_info = self.run_preflight_probe() if include_live_preflight else self._last_preflight_cache
        return {
            "config": cfg,
            "timing": timing,
            "running_job": running,
            "yesterday_counts": yesterday_counts,
            "yesterday_last_run": dict(latest_yesterday_run) if latest_yesterday_run else None,
            "recent_runs": self.list_runs(limit=25),
            "preflight": preflight_info,
            "archive": self.archive_overview(),
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="连续按天运行调度器 CLI")
    parser.add_argument("--status", action="store_true", help="查看当前调度配置、下次启动时间与昨日状态")
    parser.add_argument("--preflight", action="store_true", help="执行一次三路数据源探活")
    parser.add_argument("--run-date", metavar="YYYY-MM-DD", help="立即阻塞执行指定日期的批处理（默认昨日）")
    parser.add_argument("--daemon", action="store_true", help="前台常驻运行定时调度循环")
    args = parser.parse_args(argv)

    sched = DailyScheduler()
    if args.preflight:
        print(json.dumps(sched.run_preflight_probe(), ensure_ascii=False, indent=2))
        return 0
    if args.run_date is not None:
        day = None if args.run_date == "yesterday" else args.run_date
        out = sched.trigger_run(day, trigger_type="manual", blocking=True)
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0 if out.get("ok") else 1
    if args.daemon:
        print(f"[*] 连续运行调度守护进程已启动（北京时间当前 {fmt_beijing()}）")
        try:
            while True:
                sched.tick_once()
                time.sleep(15)
        except KeyboardInterrupt:
            return 0
    print(json.dumps(sched.get_full_state(), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())
