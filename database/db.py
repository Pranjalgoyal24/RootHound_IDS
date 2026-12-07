"""SQLite persistence layer for RootHound IDS 2.0."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator

from config import Config
from database.models import (
    DEFAULT_DETECTION_RULES,
    SCHEMA_SQL,
    VALID_ALERT_STATUSES,
    VALID_SEVERITIES,
)


def _utc_now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


class DatabaseManager:
    """Thread-safe SQLite helper using parameterized queries."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = Path(db_path or Config.DATABASE_PATH)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_db()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_db(self) -> None:
        """Create tables, indexes, default rules, and initial settings."""
        now = _utc_now_str()
        default_settings = {
            "brute_force_threshold": str(Config.BRUTE_FORCE_THRESHOLD),
            "brute_force_window_minutes": str(Config.BRUTE_FORCE_WINDOW_MINUTES),
            "event_log_limit": str(Config.EVENT_LOG_LIMIT),
            "last_collection_at": "Never",
            "last_collection_status": "Not Run",
            "last_collection_message": "Run a scan or load test events to begin.",
        }

        with self.connect() as conn:
            conn.executescript(SCHEMA_SQL)
            for rule in DEFAULT_DETECTION_RULES:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO detection_rules
                        (rule_key, name, category, description, severity, enabled, params_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    rule,
                )
            for key, value in default_settings.items():
                conn.execute(
                    """
                    INSERT OR IGNORE INTO app_settings (key, value, updated_at)
                    VALUES (?, ?, ?)
                    """,
                    (key, value, now),
                )

    # ------------------------------------------------------------------
    # Settings
    # ------------------------------------------------------------------
    def get_setting(self, key: str, default: str | None = None) -> str | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT value FROM app_settings WHERE key = ?",
                (key,),
            ).fetchone()
            return row["value"] if row else default

    def get_all_settings(self) -> dict[str, str]:
        with self.connect() as conn:
            rows = conn.execute("SELECT key, value FROM app_settings").fetchall()
            return {r["key"]: r["value"] for r in rows}

    def set_setting(self, key: str, value: str) -> None:
        now = _utc_now_str()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO app_settings (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value = excluded.value,
                    updated_at = excluded.updated_at
                """,
                (key, str(value), now),
            )

    def get_detection_rules(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM detection_rules ORDER BY id ASC"
            ).fetchall()
            results = []
            for row in rows:
                item = dict(row)
                try:
                    item["params"] = json.loads(item.get("params_json") or "{}")
                except json.JSONDecodeError:
                    item["params"] = {}
                results.append(item)
            return results

    # ------------------------------------------------------------------
    # Security Events
    # ------------------------------------------------------------------
    def insert_security_events(self, events: list[dict[str, Any]]) -> int:
        """Insert parsed security events safely, skipping duplicates by event_uid."""
        if not events:
            return 0
        now = _utc_now_str()
        inserted = 0
        with self.connect() as conn:
            for ev in events:
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO security_events (
                        event_uid, event_id, timestamp, username, source_ip,
                        logon_type, workstation, failure_reason, raw_summary,
                        source_mode, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ev["event_uid"],
                        int(ev["event_id"]),
                        ev["timestamp"],
                        ev.get("username"),
                        ev.get("source_ip"),
                        ev.get("logon_type"),
                        ev.get("workstation"),
                        ev.get("failure_reason"),
                        ev.get("raw_summary"),
                        ev.get("source_mode", "windows_security_log"),
                        now,
                    ),
                )
                if cur.rowcount > 0:
                    inserted += 1
        return inserted

    def get_security_events(
        self,
        event_id: int | None = None,
        limit: int = 200,
        source_mode: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if event_id is not None:
            clauses.append("event_id = ?")
            params.append(int(event_id))
        if source_mode:
            clauses.append("source_mode = ?")
            params.append(source_mode)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(int(limit))

        with self.connect() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM security_events
                {where_sql}
                ORDER BY timestamp DESC, id DESC
                LIMIT ?
                """,
                tuple(params),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_event_counts_over_time(self, limit_buckets: int = 12) -> list[dict[str, Any]]:
        """Group stored security events into hourly buckets for Chart.js."""
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT substr(timestamp, 1, 13) || ':00' AS bucket, COUNT(*) AS count
                FROM security_events
                GROUP BY bucket
                ORDER BY bucket DESC
                LIMIT ?
                """,
                (int(limit_buckets),),
            ).fetchall()
            return [dict(r) for r in reversed(rows)]

    # ------------------------------------------------------------------
    # Process Observations
    # ------------------------------------------------------------------
    def insert_process_observations(
        self, scan_id: str, observations: list[dict[str, Any]]
    ) -> int:
        if not observations:
            return 0
        inserted = 0
        with self.connect() as conn:
            for proc in observations:
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO process_observations (
                        observation_uid, scan_id, timestamp, pid, ppid, name,
                        exe_path, cmdline, username, create_time, is_suspicious,
                        severity, confidence, indicators_json, mitre_id,
                        mitre_name, explanation
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        proc["observation_uid"],
                        scan_id,
                        proc["timestamp"],
                        int(proc["pid"]),
                        proc.get("ppid"),
                        proc["name"],
                        proc.get("exe_path"),
                        proc.get("cmdline"),
                        proc.get("username"),
                        proc.get("create_time"),
                        1 if proc.get("is_suspicious") else 0,
                        proc.get("severity", "Info"),
                        proc.get("confidence", "Low"),
                        json.dumps(proc.get("indicators") or []),
                        proc.get("mitre_id"),
                        proc.get("mitre_name"),
                        proc.get("explanation"),
                    ),
                )
                if cur.rowcount > 0:
                    inserted += 1
        return inserted

    def get_latest_process_observations(
        self,
        suspicious_only: bool = False,
        search: str = "",
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        with self.connect() as conn:
            latest = conn.execute(
                """
                SELECT scan_id FROM process_observations
                ORDER BY id DESC LIMIT 1
                """
            ).fetchone()
            if not latest:
                return []

            clauses = ["scan_id = ?"]
            params: list[Any] = [latest["scan_id"]]

            if suspicious_only:
                clauses.append("is_suspicious = 1")
            if search.strip():
                like = f"%{search.strip()}%"
                clauses.append(
                    "(LOWER(name) LIKE LOWER(?) OR LOWER(COALESCE(cmdline, '')) LIKE LOWER(?) "
                    "OR LOWER(COALESCE(exe_path, '')) LIKE LOWER(?))"
                )
                params.extend([like, like, like])

            params.append(int(limit))
            rows = conn.execute(
                f"""
                SELECT * FROM process_observations
                WHERE {' AND '.join(clauses)}
                ORDER BY is_suspicious DESC, pid ASC
                LIMIT ?
                """,
                tuple(params),
            ).fetchall()

            results = []
            for row in rows:
                item = dict(row)
                try:
                    item["indicators"] = json.loads(item.get("indicators_json") or "[]")
                except json.JSONDecodeError:
                    item["indicators"] = []
                results.append(item)
            return results

    def get_suspicious_process_history(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM process_observations
                WHERE is_suspicious = 1
                ORDER BY timestamp DESC, id DESC
                LIMIT ?
                """,
                (int(limit),),
            ).fetchall()
            results = []
            for row in rows:
                item = dict(row)
                try:
                    item["indicators"] = json.loads(item.get("indicators_json") or "[]")
                except json.JSONDecodeError:
                    item["indicators"] = []
                results.append(item)
            return results

    # ------------------------------------------------------------------
    # Alerts
    # ------------------------------------------------------------------
    def upsert_alerts(self, alerts: list[dict[str, Any]]) -> int:
        """Insert alerts while preserving status if alert_uid already exists."""
        if not alerts:
            return 0
        now = _utc_now_str()
        inserted = 0
        with self.connect() as conn:
            for alert in alerts:
                severity = alert.get("severity", "Low")
                if severity not in VALID_SEVERITIES:
                    severity = "Low"
                status = alert.get("status", "New")
                if status not in VALID_ALERT_STATUSES:
                    status = "New"

                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO alerts (
                        alert_uid, timestamp, category, title, description,
                        severity, confidence, risk_score, source_info, evidence,
                        mitre_id, mitre_name, rule_name, recommendation,
                        status, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        alert["alert_uid"],
                        alert["timestamp"],
                        alert["category"],
                        alert["title"],
                        alert["description"],
                        severity,
                        alert.get("confidence", "Medium"),
                        int(alert.get("risk_score", 0)),
                        alert.get("source_info"),
                        alert.get("evidence"),
                        alert.get("mitre_id"),
                        alert.get("mitre_name"),
                        alert.get("rule_name"),
                        alert.get("recommendation"),
                        status,
                        now,
                    ),
                )
                if cur.rowcount > 0:
                    inserted += 1
        return inserted

    def get_alerts(
        self,
        severity: str | None = None,
        category: str | None = None,
        status: str | None = None,
        date_prefix: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []

        if severity and severity in VALID_SEVERITIES:
            clauses.append("severity = ?")
            params.append(severity)
        if category:
            clauses.append("category = ?")
            params.append(category)
        if status and status in VALID_ALERT_STATUSES:
            clauses.append("status = ?")
            params.append(status)
        if date_prefix:
            clauses.append("timestamp LIKE ?")
            params.append(f"{date_prefix.strip()}%")

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(int(limit))

        with self.connect() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM alerts
                {where_sql}
                ORDER BY timestamp DESC, id DESC
                LIMIT ?
                """,
                tuple(params),
            ).fetchall()
            return [dict(r) for r in rows]

    def update_alert_status(self, alert_uid: str, new_status: str) -> bool:
        if new_status not in VALID_ALERT_STATUSES:
            raise ValueError(f"Invalid alert status: {new_status}")
        now = _utc_now_str()
        with self.connect() as conn:
            cur = conn.execute(
                """
                UPDATE alerts
                SET status = ?, updated_at = ?
                WHERE alert_uid = ?
                """,
                (new_status, now, alert_uid),
            )
            return cur.rowcount > 0

    def get_dashboard_metrics(self) -> dict[str, Any]:
        """Compute genuine summary metrics strictly from SQLite tables."""
        with self.connect() as conn:
            total_events = conn.execute(
                "SELECT COUNT(*) AS c FROM security_events"
            ).fetchone()["c"]
            failed_logons = conn.execute(
                "SELECT COUNT(*) AS c FROM security_events WHERE event_id = 4625"
            ).fetchone()["c"]

            latest_scan = conn.execute(
                "SELECT scan_id FROM process_observations ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if latest_scan:
                suspicious_processes = conn.execute(
                    """
                    SELECT COUNT(*) AS c FROM process_observations
                    WHERE scan_id = ? AND is_suspicious = 1
                    """,
                    (latest_scan["scan_id"],),
                ).fetchone()["c"]
                total_processes = conn.execute(
                    "SELECT COUNT(*) AS c FROM process_observations WHERE scan_id = ?",
                    (latest_scan["scan_id"],),
                ).fetchone()["c"]
            else:
                suspicious_processes = 0
                total_processes = 0

            active_alerts = conn.execute(
                "SELECT COUNT(*) AS c FROM alerts WHERE status != 'Resolved'"
            ).fetchone()["c"]
            high_critical_alerts = conn.execute(
                """
                SELECT COUNT(*) AS c FROM alerts
                WHERE status != 'Resolved' AND severity IN ('High', 'Critical')
                """
            ).fetchone()["c"]

            sev_rows = conn.execute(
                """
                SELECT severity, COUNT(*) AS count
                FROM alerts
                GROUP BY severity
                """
            ).fetchall()
            severity_counts = {sev: 0 for sev in VALID_SEVERITIES}
            for r in sev_rows:
                if r["severity"] in severity_counts:
                    severity_counts[r["severity"]] = r["count"]

            cat_rows = conn.execute(
                """
                SELECT category, COUNT(*) AS count
                FROM alerts
                GROUP BY category
                ORDER BY count DESC
                """
            ).fetchall()
            category_counts = {r["category"]: r["count"] for r in cat_rows}

        return {
            "total_events": total_events,
            "failed_logons": failed_logons,
            "suspicious_processes": suspicious_processes,
            "total_processes": total_processes,
            "active_alerts": active_alerts,
            "high_critical_alerts": high_critical_alerts,
            "severity_distribution": severity_counts,
            "category_distribution": category_counts,
        }

    def clear_simulation_data(self) -> None:
        """Remove simulated test events and simulation-derived alerts if requested."""
        with self.connect() as conn:
            conn.execute(
                "DELETE FROM security_events WHERE source_mode = 'simulation'"
            )
            conn.execute(
                "DELETE FROM alerts WHERE alert_uid LIKE 'SIM-%'"
            )
