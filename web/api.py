"""JSON API endpoints for RootHound IDS 2.0."""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request

from agent.system_monitor import get_system_health
from analyzer.pipeline import load_simulation_scenario, run_monitoring_cycle
from analyzer.timeline import build_timeline
from database.db import DatabaseManager
from database.models import VALID_ALERT_STATUSES
from web.security import csrf_protected

api_bp = Blueprint("api", __name__, url_prefix="/api")


def _db() -> DatabaseManager:
    return current_app.extensions["roothound_db"]


@api_bp.route("/overview", methods=["GET"])
def api_overview():
    db = _db()
    metrics = db.get_dashboard_metrics()
    settings = db.get_all_settings()
    events_series = db.get_event_counts_over_time(limit_buckets=12)
    return jsonify(
        {
            "metrics": metrics,
            "events_over_time": events_series,
            "last_collection_at": settings.get("last_collection_at", "Never"),
            "last_collection_status": settings.get("last_collection_status", "Not Run"),
        }
    )


@api_bp.route("/alerts", methods=["GET"])
def api_alerts():
    db = _db()
    severity = request.args.get("severity")
    category = request.args.get("category")
    status = request.args.get("status")
    date_prefix = request.args.get("date")
    alerts = db.get_alerts(
        severity=severity,
        category=category,
        status=status,
        date_prefix=date_prefix,
        limit=200,
    )
    return jsonify({"count": len(alerts), "alerts": alerts})


@api_bp.route("/alerts/<alert_uid>/status", methods=["POST"])
@csrf_protected
def api_update_alert_status(alert_uid: str):
    db = _db()
    payload = request.get_json(silent=True) or request.form
    new_status = str(payload.get("status", "")).strip()
    if new_status not in VALID_ALERT_STATUSES:
        return jsonify({"error": "Invalid alert status."}), 400

    updated = db.update_alert_status(alert_uid, new_status)
    if not updated:
        return jsonify({"error": "Alert not found."}), 404
    return jsonify({"alert_uid": alert_uid, "status": new_status})


@api_bp.route("/processes", methods=["GET"])
def api_processes():
    db = _db()
    search = request.args.get("q", "")
    suspicious_only = request.args.get("suspicious") == "1"
    processes = db.get_latest_process_observations(
        suspicious_only=suspicious_only,
        search=search,
        limit=500,
    )
    return jsonify({"count": len(processes), "processes": processes})


@api_bp.route("/timeline", methods=["GET"])
def api_timeline():
    db = _db()
    event_type = request.args.get("type")
    severity = request.args.get("severity")
    entries = build_timeline(
        db,
        limit=100,
        event_type_filter=event_type,
        severity_filter=severity,
    )
    return jsonify({"count": len(entries), "timeline": entries})


@api_bp.route("/health", methods=["GET"])
def api_health():
    db = _db()
    settings = db.get_all_settings()
    health = get_system_health(
        last_collection_at=settings.get("last_collection_at", "Never"),
        last_collection_status=settings.get("last_collection_status", "Not Run"),
        last_collection_message=settings.get("last_collection_message", ""),
    )
    return jsonify(health)


@api_bp.route("/scan", methods=["POST"])
@csrf_protected
def api_scan():
    db = _db()
    result = run_monitoring_cycle(db, collect_live_logs=True, scan_processes=True)
    return jsonify(result)


@api_bp.route("/simulate", methods=["POST"])
@csrf_protected
def api_simulate():
    db = _db()
    result = load_simulation_scenario(db)
    return jsonify(result)
