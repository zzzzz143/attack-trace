# -*- coding: utf-8 -*-
"""Persistent State Layer (`super_agent.db`): Tickets, Worker Sessions, Tool Receipts & Checkpoints.

Implements the State plane of Compute / State / Environment separation:
  - `sa_tickets`: Long-lived entity-scoped tickets (`account:xxx`, `host:x.x.x.x`, `query:...`)
    supporting thread subscription so follow-up alerts or human replies route to the same session.
  - `sa_messages`: Isolated per-ticket conversation & ReAct step log (`router`, `worker`, `tool`, `human`, `watchdog`).
  - `sa_tool_receipts`: Append-only deterministic evidence ledger recording every IP, account, MAC,
    and switch port proved by sandboxed read-only tools—used by the Out-of-Loop Watchdog to verify
    zero attribution hallucination.
  - `sa_checkpoints`: Explicit Human-in-the-Loop contract gates (`p0_containment`, `candidate_arbitration`,
    `env_drift`) minimizing human attention load.
  - `sa_watchdog_events`: Out-of-loop health, lease recovery, and epistemic guardrail audit log.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any

import config

DEFAULT_SA_DB = Path(config.BASE_DIR) / "super_agent.db"

SA_SCHEMA = """
CREATE TABLE IF NOT EXISTS sa_tickets (
    ticket_id         TEXT PRIMARY KEY,
    entity_key        TEXT NOT NULL,
    title             TEXT NOT NULL,
    tier              TEXT DEFAULT 'P2',
    track             TEXT DEFAULT 'fast',          -- 'fast' (System-1) | 'deep' (System-2 Worker)
    status            TEXT DEFAULT 'open',          -- 'open' | 'running' | 'awaiting_human' | 'resolved' | 'quarantined'
    epistemic_status  TEXT DEFAULT 'pending',       -- 'pending' | 'verified' | 'quarantined'
    confidence        TEXT DEFAULT 'none',
    archetype         TEXT DEFAULT '',
    priority_score    INTEGER DEFAULT 0,
    subject_ip        TEXT DEFAULT '',
    subject_account   TEXT DEFAULT '',
    device_mac        TEXT DEFAULT '',
    device_location   TEXT DEFAULT '',
    linked_report     TEXT DEFAULT '',
    summary_md        TEXT DEFAULT '',
    worker_lease_until REAL DEFAULT 0,
    event_count       INTEGER DEFAULT 1,
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sa_tickets_entity ON sa_tickets(entity_key);
CREATE INDEX IF NOT EXISTS idx_sa_tickets_status ON sa_tickets(status, priority_score DESC);

CREATE TABLE IF NOT EXISTS sa_messages (
    msg_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id   TEXT NOT NULL,
    role        TEXT NOT NULL,   -- 'human' | 'router' | 'worker_thought' | 'tool_call' | 'tool_result' | 'worker_final' | 'watchdog'
    content     TEXT NOT NULL,
    meta_json   TEXT DEFAULT '{}',
    created_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sa_messages_ticket ON sa_messages(ticket_id, msg_id ASC);

CREATE TABLE IF NOT EXISTS sa_tool_receipts (
    receipt_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id        TEXT NOT NULL,
    tool_name        TEXT NOT NULL,
    args_json        TEXT NOT NULL,
    proved_ips       TEXT DEFAULT '[]',
    proved_accounts  TEXT DEFAULT '[]',
    proved_macs      TEXT DEFAULT '[]',
    proved_ports     TEXT DEFAULT '[]',
    raw_summary      TEXT DEFAULT '',
    elapsed_ms       REAL DEFAULT 0,
    created_at       TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sa_receipts_ticket ON sa_tool_receipts(ticket_id);

CREATE TABLE IF NOT EXISTS sa_checkpoints (
    checkpoint_id   TEXT PRIMARY KEY,
    ticket_id       TEXT NOT NULL,
    gate_type       TEXT NOT NULL,    -- 'p0_containment' | 'candidate_arbitration' | 'telemetry_degraded'
    title           TEXT NOT NULL,
    options_json    TEXT NOT NULL,
    recommendation  TEXT DEFAULT '',
    status          TEXT DEFAULT 'pending',  -- 'pending' | 'approved' | 'rejected' | 'resolved'
    decision        TEXT DEFAULT '',
    decided_by      TEXT DEFAULT '',
    decided_at      TEXT DEFAULT '',
    created_at      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sa_checkpoints_status ON sa_checkpoints(status, created_at DESC);

CREATE TABLE IF NOT EXISTS sa_watchdog_events (
    wd_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    kind        TEXT NOT NULL,        -- 'lease_recovery' | 'telemetry_stale' | 'epistemic_pass' | 'epistemic_quarantine'
    severity    TEXT NOT NULL,        -- 'INFO' | 'WARNING' | 'CRITICAL'
    target_id   TEXT DEFAULT '',
    detail      TEXT NOT NULL,
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sa_router_chat (
    chat_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    role        TEXT NOT NULL,        -- 'human' | 'router'
    content     TEXT NOT NULL,
    ticket_id   TEXT DEFAULT '',
    meta_json   TEXT DEFAULT '{}',
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sa_daily_sync_log (
    alert_date  TEXT NOT NULL,
    sync_key    TEXT NOT NULL,
    ticket_id   TEXT NOT NULL,
    synced_at   TEXT NOT NULL,
    PRIMARY KEY (alert_date, sync_key)
);
"""


def _now_str() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


class SuperAgentStore:
    """Thread-safe SQLite state store for Router, isolated Workers, and Watchdog."""

    def __init__(self, db_path: str | Path | None = None):
        self.db_path = Path(db_path) if db_path else DEFAULT_SA_DB
        self._lock = threading.RLock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=20.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _init_db(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(SA_SCHEMA)
                conn.commit()
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # Tickets
    # ------------------------------------------------------------------
    def find_active_ticket_by_entity(self, entity_key: str) -> dict[str, Any] | None:
        if not entity_key:
            return None
        conn = self._connect()
        try:
            row = conn.execute(
                """SELECT * FROM sa_tickets
                   WHERE entity_key = ? AND status != 'resolved'
                   ORDER BY updated_at DESC LIMIT 1""",
                (entity_key,),
            ).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    def get_ticket(self, ticket_id: str) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM sa_tickets WHERE ticket_id = ?", (ticket_id,)).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    def create_or_update_ticket(
        self,
        *,
        entity_key: str,
        title: str,
        tier: str = "P2",
        track: str = "fast",
        status: str = "open",
        confidence: str = "none",
        archetype: str = "",
        priority_score: int = 0,
        subject_ip: str = "",
        subject_account: str = "",
        device_mac: str = "",
        device_location: str = "",
        linked_report: str = "",
        summary_md: str = "",
        event_delta: int = 1,
        force_new: bool = False,
    ) -> tuple[dict[str, Any], bool]:
        """Return (ticket_dict, created_new). Reuses active ticket on same entity_key unless force_new."""
        with self._lock:
            now = _now_str()
            existing = None if force_new else self.find_active_ticket_by_entity(entity_key)
            conn = self._connect()
            try:
                if existing:
                    tid = existing["ticket_id"]
                    tier_rank = {"P0": 4, "P1": 3, "P2": 2, "P3": 1}
                    best_tier = tier if tier_rank.get(tier, 0) > tier_rank.get(existing["tier"], 0) else existing["tier"]
                    best_score = max(int(existing["priority_score"] or 0), int(priority_score or 0))
                    best_track = "deep" if "deep" in (existing["track"], track) else track
                    conn.execute(
                        """UPDATE sa_tickets SET
                             title = COALESCE(NULLIF(?, ''), title),
                             tier = ?,
                             track = ?,
                             priority_score = ?,
                             archetype = COALESCE(NULLIF(?, ''), archetype),
                             subject_ip = COALESCE(NULLIF(?, ''), subject_ip),
                             subject_account = COALESCE(NULLIF(?, ''), subject_account),
                             device_mac = COALESCE(NULLIF(?, ''), device_mac),
                             device_location = COALESCE(NULLIF(?, ''), device_location),
                             linked_report = COALESCE(NULLIF(?, ''), linked_report),
                             summary_md = COALESCE(NULLIF(?, ''), summary_md),
                             event_count = event_count + ?,
                             updated_at = ?
                           WHERE ticket_id = ?""",
                        (
                            title, best_tier, best_track, best_score, archetype,
                            subject_ip, subject_account, device_mac, device_location,
                            linked_report, summary_md, max(0, event_delta), now, tid,
                        ),
                    )
                    conn.commit()
                    row = conn.execute("SELECT * FROM sa_tickets WHERE ticket_id = ?", (tid,)).fetchone()
                    return dict(row), False

                tid = f"TKT-{int(time.time()) % 100000:05d}-{uuid.uuid4().hex[:4].upper()}"
                conn.execute(
                    """INSERT INTO sa_tickets (
                         ticket_id, entity_key, title, tier, track, status, epistemic_status,
                         confidence, archetype, priority_score, subject_ip, subject_account,
                         device_mac, device_location, linked_report, summary_md,
                         worker_lease_until, event_count, created_at, updated_at
                       ) VALUES (?,?,?,?,?,?,'pending',?,?,?,?,?,?,?,?,?,0,?,?,?)""",
                    (
                        tid, entity_key, title, tier, track, status,
                        confidence, archetype, int(priority_score or 0),
                        subject_ip, subject_account, device_mac, device_location,
                        linked_report, summary_md, max(1, event_delta), now, now,
                    ),
                )
                conn.commit()
                row = conn.execute("SELECT * FROM sa_tickets WHERE ticket_id = ?", (tid,)).fetchone()
                return dict(row), True
            finally:
                conn.close()

    def update_ticket_fields(self, ticket_id: str, **fields: Any) -> None:
        if not fields:
            return
        allowed = {
            "title", "tier", "track", "status", "epistemic_status", "confidence",
            "archetype", "priority_score", "subject_ip", "subject_account",
            "device_mac", "device_location", "linked_report", "summary_md",
            "worker_lease_until", "event_count",
        }
        updates = {k: v for k, v in fields.items() if k in allowed}
        if not updates:
            return
        updates["updated_at"] = _now_str()
        cols = ", ".join(f"{k} = ?" for k in updates)
        vals = list(updates.values()) + [ticket_id]
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(f"UPDATE sa_tickets SET {cols} WHERE ticket_id = ?", vals)
                conn.commit()
            finally:
                conn.close()

    def is_daily_synced(self, alert_date: str, sync_key: str) -> bool:
        if not alert_date or not sync_key:
            return False
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT 1 FROM sa_daily_sync_log WHERE alert_date = ? AND sync_key = ? LIMIT 1",
                (alert_date, sync_key),
            ).fetchone()
            return row is not None
        finally:
            conn.close()

    def mark_daily_synced(self, alert_date: str, sync_key: str, ticket_id: str) -> None:
        if not alert_date or not sync_key:
            return
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """INSERT OR REPLACE INTO sa_daily_sync_log (alert_date, sync_key, ticket_id, synced_at)
                       VALUES (?, ?, ?, ?)""",
                    (alert_date, sync_key, ticket_id, _now_str()),
                )
                conn.commit()
            finally:
                conn.close()

    def has_pending_checkpoint(self, ticket_id: str, gate_type: str = "") -> bool:
        conn = self._connect()
        try:
            if gate_type:
                row = conn.execute(
                    "SELECT 1 FROM sa_checkpoints WHERE ticket_id = ? AND gate_type = ? AND status = 'pending' LIMIT 1",
                    (ticket_id, gate_type),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT 1 FROM sa_checkpoints WHERE ticket_id = ? AND status = 'pending' LIMIT 1",
                    (ticket_id,),
                ).fetchone()
            return row is not None
        finally:
            conn.close()

    def list_tickets(
        self,
        *,
        status: str = "",
        tier: str = "",
        track: str = "",
        q: str = "",
        limit: int = 80,
    ) -> list[dict[str, Any]]:
        clauses = ["1=1"]
        params: list[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if tier:
            clauses.append("tier = ?")
            params.append(tier.upper())
        if track:
            clauses.append("track = ?")
            params.append(track)
        if q:
            like = f"%{q.strip()}%"
            clauses.append(
                "(ticket_id LIKE ? OR entity_key LIKE ? OR title LIKE ? "
                "OR subject_ip LIKE ? OR subject_account LIKE ? OR device_mac LIKE ?)"
            )
            params.extend([like] * 6)
        params.append(int(limit))
        conn = self._connect()
        try:
            rows = conn.execute(
                f"""SELECT * FROM sa_tickets
                    WHERE {' AND '.join(clauses)}
                    ORDER BY CASE status WHEN 'awaiting_human' THEN 0 WHEN 'running' THEN 1 WHEN 'open' THEN 2 ELSE 3 END,
                             priority_score DESC, updated_at DESC
                    LIMIT ?""",
                params,
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Isolated Worker Session Messages & Tool Receipts
    # ------------------------------------------------------------------
    def append_message(
        self,
        ticket_id: str,
        role: str,
        content: str,
        meta: dict[str, Any] | None = None,
    ) -> int:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    "INSERT INTO sa_messages (ticket_id, role, content, meta_json, created_at) VALUES (?,?,?,?,?)",
                    (ticket_id, role, content, json.dumps(meta or {}, ensure_ascii=False), _now_str()),
                )
                conn.commit()
                return int(cur.lastrowid or 0)
            finally:
                conn.close()

    def get_messages(self, ticket_id: str) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM sa_messages WHERE ticket_id = ? ORDER BY msg_id ASC",
                (ticket_id,),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                try:
                    d["meta"] = json.loads(d.pop("meta_json", "{}") or "{}")
                except ValueError:
                    d["meta"] = {}
                out.append(d)
            return out
        finally:
            conn.close()

    def record_tool_receipt(
        self,
        *,
        ticket_id: str,
        tool_name: str,
        args: dict[str, Any],
        proved_ips: list[str] | None = None,
        proved_accounts: list[str] | None = None,
        proved_macs: list[str] | None = None,
        proved_ports: list[str] | None = None,
        raw_summary: str = "",
        elapsed_ms: float = 0.0,
    ) -> int:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    """INSERT INTO sa_tool_receipts (
                         ticket_id, tool_name, args_json, proved_ips, proved_accounts,
                         proved_macs, proved_ports, raw_summary, elapsed_ms, created_at
                       ) VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (
                        ticket_id,
                        tool_name,
                        json.dumps(args, ensure_ascii=False),
                        json.dumps(sorted(set(x for x in (proved_ips or []) if x)), ensure_ascii=False),
                        json.dumps(sorted(set(x for x in (proved_accounts or []) if x)), ensure_ascii=False),
                        json.dumps(sorted(set(x.lower() for x in (proved_macs or []) if x)), ensure_ascii=False),
                        json.dumps(sorted(set(str(x) for x in (proved_ports or []) if x)), ensure_ascii=False),
                        raw_summary[:1000],
                        round(float(elapsed_ms), 1),
                        _now_str(),
                    ),
                )
                conn.commit()
                return int(cur.lastrowid or 0)
            finally:
                conn.close()

    def get_tool_receipts(self, ticket_id: str) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM sa_tool_receipts WHERE ticket_id = ? ORDER BY receipt_id ASC",
                (ticket_id,),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                for col in ("args_json", "proved_ips", "proved_accounts", "proved_macs", "proved_ports"):
                    key = col.replace("_json", "")
                    try:
                        d[key] = json.loads(d.pop(col, "[]") or "[]")
                    except ValueError:
                        d[key] = []
                out.append(d)
            return out
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Human-in-the-Loop Checkpoints
    # ------------------------------------------------------------------
    def create_checkpoint(
        self,
        *,
        ticket_id: str,
        gate_type: str,
        title: str,
        options: list[str],
        recommendation: str = "",
    ) -> dict[str, Any]:
        with self._lock:
            conn = self._connect()
            try:
                existing = conn.execute(
                    """SELECT * FROM sa_checkpoints
                       WHERE ticket_id = ? AND gate_type = ? AND status = 'pending'
                       LIMIT 1""",
                    (ticket_id, gate_type),
                ).fetchone()
                if existing:
                    d = dict(existing)
                    d["options"] = json.loads(d.pop("options_json", "[]") or "[]")
                    return d

                cid = f"CHK-{uuid.uuid4().hex[:8].upper()}"
                now = _now_str()
                conn.execute(
                    """INSERT INTO sa_checkpoints (
                         checkpoint_id, ticket_id, gate_type, title, options_json,
                         recommendation, status, created_at
                       ) VALUES (?,?,?,?,?,?,'pending',?)""",
                    (cid, ticket_id, gate_type, title, json.dumps(options, ensure_ascii=False), recommendation, now),
                )
                conn.execute(
                    "UPDATE sa_tickets SET status = 'awaiting_human', updated_at = ? WHERE ticket_id = ?",
                    (now, ticket_id),
                )
                conn.commit()
                row = conn.execute("SELECT * FROM sa_checkpoints WHERE checkpoint_id = ?", (cid,)).fetchone()
                d = dict(row)
                d["options"] = json.loads(d.pop("options_json", "[]") or "[]")
                return d
            finally:
                conn.close()

    def resolve_checkpoint(self, checkpoint_id: str, decision: str, decided_by: str = "operator") -> dict[str, Any] | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM sa_checkpoints WHERE checkpoint_id = ?", (checkpoint_id,)
                ).fetchone()
                if not row:
                    return None
                now = _now_str()
                new_status = "rejected" if ("忽略" in decision or "误报" in decision or "驳回" in decision) else "approved"
                conn.execute(
                    """UPDATE sa_checkpoints
                       SET status = ?, decision = ?, decided_by = ?, decided_at = ?
                       WHERE checkpoint_id = ?""",
                    (new_status, decision, decided_by, now, checkpoint_id),
                )
                tid = row["ticket_id"]
                rem = conn.execute(
                    "SELECT count(*) FROM sa_checkpoints WHERE ticket_id = ? AND status = 'pending'",
                    (tid,),
                ).fetchone()[0]
                if rem == 0:
                    keep_open = any(w in decision for w in ("暂存观察", "等待后续", "继续观察"))
                    t_status = "open" if keep_open else ("resolved" if new_status in ("approved", "rejected") else "open")
                    conn.execute(
                        "UPDATE sa_tickets SET status = ?, updated_at = ? WHERE ticket_id = ?",
                        (t_status, now, tid),
                    )
                conn.commit()
                updated = conn.execute(
                    "SELECT * FROM sa_checkpoints WHERE checkpoint_id = ?", (checkpoint_id,)
                ).fetchone()
                d = dict(updated)
                d["options"] = json.loads(d.pop("options_json", "[]") or "[]")
                return d
            finally:
                conn.close()

    def list_checkpoints(self, status: str = "") -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            if status:
                rows = conn.execute(
                    "SELECT * FROM sa_checkpoints WHERE status = ? ORDER BY created_at DESC LIMIT 60",
                    (status,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """SELECT * FROM sa_checkpoints
                       ORDER BY CASE status WHEN 'pending' THEN 0 ELSE 1 END, created_at DESC LIMIT 60"""
                ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                try:
                    d["options"] = json.loads(d.pop("options_json", "[]") or "[]")
                except ValueError:
                    d["options"] = []
                out.append(d)
            return out
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Watchdog Events & Router Global Chat
    # ------------------------------------------------------------------
    def log_watchdog(self, kind: str, severity: str, detail: str, target_id: str = "") -> None:
        with self._lock:
            conn = self._connect()
            try:
                # Deduplicate identical consecutive telemetry warnings within last 20 rows
                recent = conn.execute(
                    "SELECT kind, target_id, detail FROM sa_watchdog_events ORDER BY wd_id DESC LIMIT 15"
                ).fetchall()
                if any(r["kind"] == kind and r["target_id"] == target_id and r["detail"] == detail for r in recent):
                    return
                conn.execute(
                    "INSERT INTO sa_watchdog_events (kind, severity, target_id, detail, created_at) VALUES (?,?,?,?,?)",
                    (kind, severity, target_id, detail, _now_str()),
                )
                conn.commit()
            finally:
                conn.close()

    def list_watchdog_events(self, limit: int = 40) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM sa_watchdog_events ORDER BY wd_id DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def append_router_chat(self, role: str, content: str, ticket_id: str = "", meta: dict[str, Any] | None = None) -> int:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    "INSERT INTO sa_router_chat (role, content, ticket_id, meta_json, created_at) VALUES (?,?,?,?,?)",
                    (role, content, ticket_id, json.dumps(meta or {}, ensure_ascii=False), _now_str()),
                )
                conn.commit()
                return int(cur.lastrowid or 0)
            finally:
                conn.close()

    def list_router_chat(self, limit: int = 40) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM sa_router_chat ORDER BY chat_id DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
            out = []
            for r in reversed(rows):
                d = dict(r)
                try:
                    d["meta"] = json.loads(d.pop("meta_json", "{}") or "{}")
                except ValueError:
                    d["meta"] = {}
                out.append(d)
            return out
        finally:
            conn.close()

    def summary_counts(self) -> dict[str, Any]:
        conn = self._connect()
        try:
            t_row = conn.execute(
                """SELECT count(*) AS total,
                          sum(CASE WHEN status='awaiting_human' THEN 1 ELSE 0 END) AS awaiting_human,
                          sum(CASE WHEN status='running' THEN 1 ELSE 0 END) AS running,
                          sum(CASE WHEN status='open' THEN 1 ELSE 0 END) AS open_cnt,
                          sum(CASE WHEN status='resolved' THEN 1 ELSE 0 END) AS resolved,
                          sum(CASE WHEN track='deep' THEN 1 ELSE 0 END) AS deep_track,
                          sum(CASE WHEN epistemic_status='verified' THEN 1 ELSE 0 END) AS verified,
                          sum(CASE WHEN epistemic_status='quarantined' THEN 1 ELSE 0 END) AS quarantined
                   FROM sa_tickets"""
            ).fetchone()
            c_pending = conn.execute(
                "SELECT count(*) FROM sa_checkpoints WHERE status='pending'"
            ).fetchone()[0]
            r_cnt = conn.execute("SELECT count(*) FROM sa_tool_receipts").fetchone()[0]
            w_cnt = conn.execute("SELECT count(*) FROM sa_watchdog_events").fetchone()[0]
            return {
                "tickets_total": int(t_row["total"] or 0),
                "awaiting_human": int(t_row["awaiting_human"] or 0),
                "running": int(t_row["running"] or 0),
                "open": int(t_row["open_cnt"] or 0),
                "resolved": int(t_row["resolved"] or 0),
                "deep_track": int(t_row["deep_track"] or 0),
                "verified": int(t_row["verified"] or 0),
                "quarantined": int(t_row["quarantined"] or 0),
                "pending_checkpoints": int(c_pending or 0),
                "tool_receipts": int(r_cnt or 0),
                "watchdog_events": int(w_cnt or 0),
            }
        finally:
            conn.close()
