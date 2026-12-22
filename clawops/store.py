"""Local-only SQLite WAL state store + size-rotated JSONL event log."""

from __future__ import annotations

import json
import re
import logging
import os
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    target_id TEXT NOT NULL,
    source TEXT NOT NULL,
    status TEXT NOT NULL,
    summary TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_snapshots_target_ts ON snapshots(target_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_snapshots_ts ON snapshots(ts);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    target_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    dedup_key TEXT NOT NULL,
    summary TEXT NOT NULL,
    triage_json TEXT,
    injection_detected INTEGER NOT NULL DEFAULT 0,
    resolved INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_incidents_ts ON incidents(ts DESC);

CREATE TABLE IF NOT EXISTS actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    target_id TEXT NOT NULL,
    action_type TEXT NOT NULL,
    outcome TEXT NOT NULL,
    details_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_actions_ts ON actions(ts DESC);

CREATE TABLE IF NOT EXISTS deployments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    target_id TEXT NOT NULL,
    from_version TEXT NOT NULL,
    to_version TEXT NOT NULL,
    state TEXT NOT NULL,
    reason TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_deployments_ts ON deployments(ts DESC);
"""


_DEFAULT_REDACTION: Any = None


def set_default_redaction(cfg: Any) -> None:
    """Use the operator's redaction settings (custom literals included) for everything the store writes down."""
    global _DEFAULT_REDACTION
    _DEFAULT_REDACTION = cfg


_TELLING_KEY = re.compile(r"(?i)pass(?:word|wd|phrase)?|secret|token|api[_-]?key|private[_-]?key|credential|authorization|bearer|cookie")


class StateStore:
    """Zero-dependency local SQLite WAL database + rotating JSONL audit log."""

    def __init__(
        self,
        data_dir: Path,
        retention_days: int = 14,
        max_jsonl_bytes: int = 10 * 1024 * 1024,
        max_jsonl_backups: int = 7,
    ) -> None:
        self.data_dir = Path(data_dir).expanduser()
        self.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name != "nt":
            try:
                os.chmod(self.data_dir, 0o700)             # approvals and summaries are for this user only
            except OSError:
                pass
        self.db_path = self.data_dir / "clawops.db"
        self.events_path = self.data_dir / "events.jsonl"
        self.retention_days = retention_days
        self.max_jsonl_bytes = max_jsonl_bytes
        self.max_jsonl_backups = max_jsonl_backups
        self._init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """Open a SQLite WAL connection, commit/rollback, and ALWAYS close in finally (Audit #8 T1)."""
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA busy_timeout=5000;")
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA_SQL)

    def _rotate_jsonl_if_needed(self) -> None:
        try:
            if not self.events_path.exists() or self.events_path.stat().st_size < self.max_jsonl_bytes:
                return
            for idx in range(self.max_jsonl_backups - 1, 0, -1):
                src = self.data_dir / f"events.jsonl.{idx}"
                dst = self.data_dir / f"events.jsonl.{idx + 1}"
                if src.exists():
                    src.replace(dst)
            self.events_path.replace(self.data_dir / "events.jsonl.1")
        except OSError:
            # On Windows a file held open elsewhere cannot be renamed. Keep writing to it and rotate next time: a full
            # log must never stop a decision from being recorded (an approval would otherwise be burned half-way).
            return

    def _clean(self, payload: Any) -> Any:
        """Redact and bound everything before it is written down (logs, events, action details)."""
        from clawops.scrubber import redact_text            # local import: scrubber must not depend on the store

        from urllib.parse import unquote

        cfg = getattr(self, "redaction", None) or _DEFAULT_REDACTION
        budget = [100]                                        # strings per event: the work stays bounded however it is shaped

        def clean(value: Any) -> Any:
            if isinstance(value, str):
                budget[0] -= 1
                if budget[0] < 0:
                    return ""
                value = value[:2000]                         # bound the work before the regexes run; cut to size after redaction
                decoded = value
                for _ in range(3):                            # password%3Dx, pass%77ord=x and doubly encoded forms
                    again = unquote(decoded)
                    if again == decoded:
                        break
                    decoded = again
                if decoded != value and redact_text(decoded, cfg)[1]:
                    value = decoded
                return redact_text(value, cfg)[0][:500]      # cut after redaction, so a secret straddling the cut is not left half-shown
            if isinstance(value, dict):
                out: dict[str, Any] = {}
                for k, v in value.items():
                    key = clean(str(k))[:200]
                    if _TELLING_KEY.search(str(k)) and not str(k).lower().endswith("_env") and v not in (None, "", False, True, 0):
                        out[key] = "[REDACTED_SECRET]"          # whatever shape the value has (number, list, nested)
                        continue
                    # A secret under a telling key ({"password": "..."}) is seen by the scrubber only as key and value together.
                    if isinstance(v, str) and v and redact_text(f"{str(k)[:200]}={v[:2000]}", cfg)[1] and not redact_text(v[:2000], cfg)[1]:
                        out[key] = "[REDACTED_SECRET]"
                    else:
                        out[key] = clean(v)
                return out
            if isinstance(value, (list, tuple)):
                return [clean(v) for v in value]
            return value

        return clean(payload)

    def append_event(self, kind: str, payload: dict[str, Any]) -> None:
        """Append a structured event line to events.jsonl with size-based rotation."""
        self._rotate_jsonl_if_needed()
        payload = self._clean(payload)
        record = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "kind": kind,
            **payload,
        }
        try:
            with self.events_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, sort_keys=True) + "\n")
        except OSError:
            # The database row is the record. A log file another process is rotating, or that has no room, must not turn a
            # decision that already happened (an approval used, a reading stored) into an error.
            logging.getLogger("clawops.store").warning("could not append to %s", self.events_path.name)

    def record_snapshot(
        self,
        target_id: str,
        source: str,
        status: str,
        summary: str,
        payload: dict[str, Any],
    ) -> int:
        ts = time.time()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO snapshots (ts, target_id, source, status, summary, payload_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (ts, target_id, source, status, summary, json.dumps(payload, sort_keys=True)),
            )
            row_id = int(cur.lastrowid or 0)
        self.append_event(
            "snapshot",
            {"target_id": target_id, "source": source, "status": status, "summary": summary},
        )
        return row_id

    def latest_snapshots(self) -> list[dict[str, Any]]:
        """Return the latest snapshot per target_id."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT s.*
                FROM snapshots s
                INNER JOIN (
                    SELECT target_id, MAX(id) AS max_id
                    FROM snapshots
                    GROUP BY target_id
                ) latest ON s.id = latest.max_id
                ORDER BY s.target_id ASC
                """
            ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["payload"] = json.loads(item.pop("payload_json"))
            results.append(item)
        return results

    def snapshot_history(
        self, since: float = 0.0, target_id: str | None = None, limit: int = 5000
    ) -> list[dict[str, Any]]:
        """Read-only time series of snapshots (oldest first) for graphs."""
        query = "SELECT ts, target_id, source, status, payload_json FROM snapshots WHERE ts >= ?"
        args: list[Any] = [since]
        if target_id is not None:
            query += " AND target_id = ?"
            args.append(target_id)
        query += " ORDER BY ts DESC LIMIT ?"
        args.append(max(1, min(int(limit), 200000)))
        with self._connect() as conn:
            rows = conn.execute(query, args).fetchall()
        results: list[dict[str, Any]] = []
        for row in reversed(rows):
            item = dict(row)
            try:
                payload = json.loads(item.pop("payload_json"))
            except ValueError:
                payload = {}
            metrics = payload.get("metrics") if isinstance(payload, dict) else None
            item["metrics"] = metrics if isinstance(metrics, dict) else {}
            results.append(item)
        return results

    def record_incident(
        self,
        target_id: str,
        severity: str,
        category: str,
        dedup_key: str,
        summary: str,
        triage: dict[str, Any] | None = None,
        injection_detected: bool = False,
    ) -> int:
        ts = time.time()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO incidents (
                    ts, target_id, severity, category, dedup_key,
                    summary, triage_json, injection_detected
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    target_id,
                    severity,
                    category,
                    dedup_key,
                    self._clean(summary),
                    json.dumps(self._clean(triage), sort_keys=True) if triage is not None else None,
                    1 if injection_detected else 0,
                ),
            )
            row_id = int(cur.lastrowid or 0)
        self.append_event(
            "incident",
            {
                "id": row_id,
                "target_id": target_id,
                "severity": severity,
                "category": category,
                "summary": summary,
                "injection_detected": injection_detected,
            },
        )
        return row_id

    def recent_incidents(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            raw_triage = item.pop("triage_json")
            item["triage"] = json.loads(raw_triage) if raw_triage else None
            item["injection_detected"] = bool(item["injection_detected"])
            item["resolved"] = bool(item["resolved"])
            results.append(item)
        return results

    def record_action(
        self, target_id: str, action_type: str, outcome: str, details: dict[str, Any]
    ) -> int:
        ts = time.time()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO actions (ts, target_id, action_type, outcome, details_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (ts, target_id, action_type, outcome, json.dumps(self._clean(details), sort_keys=True)),
            )
            row_id = int(cur.lastrowid or 0)
        self.append_event(
            "action",
            {
                "id": row_id,
                "target_id": target_id,
                "action_type": action_type,
                "outcome": outcome,
                "details": details,
            },
        )
        return row_id

    def recent_actions(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM actions ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["details"] = json.loads(item.pop("details_json"))
            results.append(item)
        return results

    def record_deployment(
        self,
        target_id: str,
        from_version: str,
        to_version: str,
        state: str,
        reason: str,
    ) -> int:
        ts = time.time()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO deployments (ts, target_id, from_version, to_version, state, reason)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (ts, target_id, from_version, to_version, state, self._clean(reason)),
            )
            row_id = int(cur.lastrowid or 0)
        self.append_event(
            "deployment",
            {
                "id": row_id,
                "target_id": target_id,
                "from_version": from_version,
                "to_version": to_version,
                "state": state,
                "reason": reason,
            },
        )
        return row_id

    def recent_deployments(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM deployments ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(row) for row in rows]

    def prune_old_records(self, now: float | None = None) -> dict[str, int]:
        """Remove records older than retention_days to keep disk usage bounded."""
        cutoff = (now if now is not None else time.time()) - (self.retention_days * 86400)
        deleted: dict[str, int] = {}
        with self._connect() as conn:
            for table in ("snapshots", "incidents", "actions", "deployments"):
                cur = conn.execute(f"DELETE FROM {table} WHERE ts < ?", (cutoff,))
                deleted[table] = cur.rowcount
            try:
                cur = conn.execute("DELETE FROM approvals WHERE ts < ? AND state != 'pending'", (cutoff,))
                deleted["approvals"] = cur.rowcount
            except sqlite3.OperationalError:        # the approvals table is created by the approvals queue, on first use
                pass
        return deleted
