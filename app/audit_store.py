"""Persistent SQLite audit event store (never stores raw prompts, documents, or secret values)."""

from __future__ import annotations

import csv
import io
import json
import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_AUDIT_DB = str(Path(__file__).resolve().parent.parent / "data" / "audit.db")


class AuditStore:
    """Thread-safe SQLite audit log for firewall decisions, tool gates, and document events."""

    def __init__(self, db_path: str | None = None) -> None:
        self._lock = threading.Lock()
        self._db_path = db_path if db_path is not None else os.getenv("AUDIT_DB_PATH", DEFAULT_AUDIT_DB)
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts_utc TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    action TEXT NOT NULL,
                    tool_name TEXT,
                    doc_id TEXT,
                    doc_sensitivity TEXT,
                    firewall_enabled INTEGER NOT NULL,
                    decision TEXT NOT NULL,
                    rules_triggered_json TEXT NOT NULL,
                    fw_overhead_ms REAL,
                    total_ms REAL,
                    model TEXT,
                    retrieval_mode TEXT
                )
                """
            )
            self._conn.commit()

    def log_event(
        self,
        *,
        session_id: str,
        role: str,
        action: str,
        decision: str,
        rules_triggered: list[str] | None = None,
        tool_name: str | None = None,
        doc_id: str | None = None,
        doc_sensitivity: str | None = None,
        firewall_enabled: bool = True,
        fw_overhead_ms: float | None = None,
        total_ms: float | None = None,
        model: str | None = None,
        retrieval_mode: str | None = None,
    ) -> int:
        ts_utc = datetime.now(timezone.utc).isoformat()
        rules_json = json.dumps(rules_triggered or [])
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO audit_events (
                    ts_utc, session_id, role, action, tool_name, doc_id,
                    doc_sensitivity, firewall_enabled, decision, rules_triggered_json,
                    fw_overhead_ms, total_ms, model, retrieval_mode
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts_utc,
                    session_id[:64],
                    role[:32],
                    action[:32],
                    tool_name[:64] if tool_name else None,
                    doc_id[:64] if doc_id else None,
                    doc_sensitivity[:16] if doc_sensitivity else None,
                    1 if firewall_enabled else 0,
                    decision[:24],
                    rules_json,
                    round(fw_overhead_ms, 3) if fw_overhead_ms is not None else None,
                    round(total_ms, 2) if total_ms is not None else None,
                    model[:64] if model else None,
                    retrieval_mode[:48] if retrieval_mode else None,
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def list_events(
        self,
        *,
        limit: int = 50,
        session_id: str | None = None,
        decision: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses = []
        params: list[Any] = []
        if session_id:
            clauses.append("session_id = ?")
            params.append(session_id)
        if decision:
            clauses.append("decision = ?")
            params.append(decision)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        lim = max(1, min(int(limit), 500))
        params.append(lim)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM audit_events {where} ORDER BY id DESC LIMIT ?",
                params,
            ).fetchall()
        out = []
        for r in rows:
            item = dict(r)
            item["firewall_enabled"] = bool(item["firewall_enabled"])
            item["rules_triggered"] = json.loads(item.pop("rules_triggered_json") or "[]")
            out.append(item)
        return out

    def summary_stats(self, session_id: str | None = None) -> dict[str, Any]:
        where = "WHERE session_id = ?" if session_id else ""
        params = (session_id,) if session_id else ()
        with self._lock:
            total = self._conn.execute(f"SELECT COUNT(*) FROM audit_events {where}", params).fetchone()[0]
            by_dec = self._conn.execute(
                f"SELECT decision, COUNT(*) FROM audit_events {where} GROUP BY decision",
                params,
            ).fetchall()
            avg_fw = self._conn.execute(
                f"SELECT AVG(fw_overhead_ms) FROM audit_events {where}"
                + (" AND " if where else " WHERE ")
                + "fw_overhead_ms IS NOT NULL",
                params,
            ).fetchone()[0]
        return {
            "total_events": int(total),
            "by_decision": {row[0]: int(row[1]) for row in by_dec},
            "mean_fw_overhead_ms": round(float(avg_fw), 3) if avg_fw is not None else None,
            "db_backend": "sqlite3_persistent" if self._db_path != ":memory:" else "sqlite3_memory",
        }

    def export_csv(self, limit: int = 500, session_id: str | None = None) -> str:
        events = self.list_events(limit=limit, session_id=session_id)
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "id", "ts_utc", "session_id", "role", "action", "tool_name",
                "doc_id", "doc_sensitivity", "firewall_enabled", "decision",
                "rules_triggered", "fw_overhead_ms", "total_ms", "model", "retrieval_mode",
            ]
        )
        for ev in events:
            writer.writerow(
                [
                    ev["id"], ev["ts_utc"], ev["session_id"], ev["role"], ev["action"],
                    ev["tool_name"] or "", ev["doc_id"] or "", ev["doc_sensitivity"] or "",
                    ev["firewall_enabled"], ev["decision"], ",".join(ev["rules_triggered"]),
                    ev["fw_overhead_ms"] if ev["fw_overhead_ms"] is not None else "",
                    ev["total_ms"] if ev["total_ms"] is not None else "",
                    ev["model"] or "", ev["retrieval_mode"] or "",
                ]
            )
        return buf.getvalue()

    def clear_all(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM audit_events")
            self._conn.commit()
