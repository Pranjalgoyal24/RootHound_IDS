"""Chronological security timeline builder backed by SQLite telemetry."""

from __future__ import annotations

from typing import Any

from config import Config
from database.db import DatabaseManager


def build_timeline(
    db: DatabaseManager,
    limit: int = Config.TIMELINE_LIMIT,
    event_type_filter: str | None = None,
    severity_filter: str | None = None,
) -> list[dict[str, Any]]:
    """Build a unified chronological timeline from stored events, processes, and alerts."""
    entries: list[dict[str, Any]] = []

    if not event_type_filter or event_type_filter == "Alert":
        for alert in db.get_alerts(severity=severity_filter, limit=limit):
            entries.append(
                {
                    "timestamp": alert["timestamp"],
                    "event_type": "Alert",
                    "source": alert.get("source_info") or "Detection Engine",
                    "severity": alert["severity"],
                    "description": f"[{alert['category']}] {alert['title']}",
                    "details": alert["description"],
                }
            )

    if not event_type_filter or event_type_filter == "Failed Logon":
        if not severity_filter or severity_filter in ("Low", "Info"):
            for ev in db.get_security_events(limit=limit):
                source = ev.get("source_ip") or ev.get("workstation") or "Unavailable IP"
                user = ev.get("username") or "Unavailable"
                entries.append(
                    {
                        "timestamp": ev["timestamp"],
                        "event_type": "Failed Logon",
                        "source": f"{source} ({user})",
                        "severity": "Low",
                        "description": ev.get("raw_summary")
                        or f"Windows Event ID {ev['event_id']}",
                        "details": ev.get("failure_reason") or "",
                    }
                )

    if not event_type_filter or event_type_filter == "Suspicious Process":
        for proc in db.get_suspicious_process_history(limit=limit):
            if severity_filter and proc.get("severity") != severity_filter:
                continue
            entries.append(
                {
                    "timestamp": proc["timestamp"],
                    "event_type": "Suspicious Process",
                    "source": f"{proc['name']} (PID {proc['pid']})",
                    "severity": proc.get("severity") or "Medium",
                    "description": proc.get("explanation")
                    or "Suspicious process indicator observed.",
                    "details": proc.get("cmdline") or proc.get("exe_path") or "",
                }
            )

    entries.sort(key=lambda item: item["timestamp"], reverse=True)
    return entries[:limit]
