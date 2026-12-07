"""End-to-end collection, detection, risk scoring, and persistence pipeline."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Callable

from agent.collect_logs import collect_logs, generate_sample_security_events
from analyzer.detect_intrusion import detect_brute_force
from analyzer.process_analyzer import analyze_processes
from analyzer.risk_engine import evaluate_and_normalize_alerts
from config import Config
from database.db import DatabaseManager


def _read_thresholds(db: DatabaseManager) -> tuple[int, int, int]:
    try:
        threshold = int(
            db.get_setting("brute_force_threshold", str(Config.BRUTE_FORCE_THRESHOLD))
            or Config.BRUTE_FORCE_THRESHOLD
        )
    except ValueError:
        threshold = Config.BRUTE_FORCE_THRESHOLD

    try:
        window_min = int(
            db.get_setting(
                "brute_force_window_minutes", str(Config.BRUTE_FORCE_WINDOW_MINUTES)
            )
            or Config.BRUTE_FORCE_WINDOW_MINUTES
        )
    except ValueError:
        window_min = Config.BRUTE_FORCE_WINDOW_MINUTES

    try:
        event_limit = int(
            db.get_setting("event_log_limit", str(Config.EVENT_LOG_LIMIT))
            or Config.EVENT_LOG_LIMIT
        )
    except ValueError:
        event_limit = Config.EVENT_LOG_LIMIT

    return max(1, threshold), max(1, window_min), max(1, event_limit)


def run_monitoring_cycle(
    db: DatabaseManager,
    collect_live_logs: bool = True,
    scan_processes: bool = True,
    reader_fn: Callable[[], list[Any]] | None = None,
) -> dict[str, Any]:
    """Execute one complete host monitoring cycle and persist results to SQLite."""
    threshold, window_minutes, event_limit = _read_thresholds(db)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    log_result: dict[str, Any] = {
        "status": "skipped",
        "message": "Log collection skipped.",
        "events": [],
    }
    events_inserted = 0

    if collect_live_logs:
        log_result = collect_logs(limit=event_limit, reader_fn=reader_fn)
        if log_result["events"]:
            events_inserted = db.insert_security_events(log_result["events"])
        db.set_setting("last_collection_at", now_str)
        db.set_setting("last_collection_status", log_result["status"])
        db.set_setting("last_collection_message", log_result["message"])

    # Run brute-force detection against persisted Event 4625 history
    stored_events = db.get_security_events(event_id=4625, limit=1000)
    bf_alerts = detect_brute_force(
        stored_events,
        threshold=threshold,
        window_minutes=window_minutes,
    )

    proc_alerts: list[dict[str, Any]] = []
    proc_total = 0
    proc_suspicious = 0
    if scan_processes:
        proc_result = analyze_processes()
        proc_total = proc_result["total_scanned"]
        proc_suspicious = len(proc_result["suspicious_processes"])
        db.insert_process_observations(
            proc_result["scan_id"], proc_result["all_processes"]
        )
        proc_alerts = proc_result["alerts"]

    normalized_alerts = evaluate_and_normalize_alerts(bf_alerts + proc_alerts)
    alerts_inserted = db.upsert_alerts(normalized_alerts)

    return {
        "timestamp": now_str,
        "log_status": log_result["status"],
        "log_message": log_result["message"],
        "events_collected": len(log_result["events"]),
        "events_inserted": events_inserted,
        "processes_scanned": proc_total,
        "suspicious_processes": proc_suspicious,
        "alerts_generated": len(normalized_alerts),
        "alerts_inserted": alerts_inserted,
    }


def load_simulation_scenario(db: DatabaseManager) -> dict[str, Any]:
    """Load safe dummy Event 4625 records into SQLite and run brute-force detection."""
    threshold, window_minutes, _ = _read_thresholds(db)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    sample_events = generate_sample_security_events()
    events_inserted = db.insert_security_events(sample_events)

    db.set_setting("last_collection_at", now_str)
    db.set_setting("last_collection_status", "simulation")
    db.set_setting(
        "last_collection_message",
        f"Loaded {len(sample_events)} safe simulated Event 4625 records for demonstration.",
    )

    stored_events = db.get_security_events(event_id=4625, limit=1000)
    bf_alerts = detect_brute_force(
        stored_events,
        threshold=threshold,
        window_minutes=window_minutes,
    )
    normalized_alerts = evaluate_and_normalize_alerts(bf_alerts)
    alerts_inserted = db.upsert_alerts(normalized_alerts)

    return {
        "timestamp": now_str,
        "events_loaded": len(sample_events),
        "events_inserted": events_inserted,
        "alerts_generated": len(normalized_alerts),
        "alerts_inserted": alerts_inserted,
    }
