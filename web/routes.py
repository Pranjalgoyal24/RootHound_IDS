"""HTML dashboard routes for RootHound IDS 2.0."""

from __future__ import annotations

from urllib.parse import urlparse

from flask import (
    Blueprint,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    url_for,
)

from agent.system_monitor import get_system_health
from analyzer.pipeline import load_simulation_scenario, run_monitoring_cycle
from analyzer.summary_engine import generate_summary
from analyzer.timeline import build_timeline
from database.db import DatabaseManager
from database.models import VALID_ALERT_STATUSES, VALID_SEVERITIES
from web.security import csrf_protected

web_bp = Blueprint("web", __name__)


def _db() -> DatabaseManager:
    return current_app.extensions["roothound_db"]


def _safe_redirect_back(default_endpoint: str) -> str:
    ref = request.form.get("next") or request.referrer or ""
    parsed = urlparse(ref)
    if parsed.path and not parsed.netloc:
        return parsed.path + (f"?{parsed.query}" if parsed.query else "")
    return url_for(default_endpoint)


@web_bp.route("/")
def dashboard():
    db = _db()
    metrics = db.get_dashboard_metrics()
    alerts = db.get_alerts(limit=10)
    settings = db.get_all_settings()
    timeline = build_timeline(db, limit=10)
    events_series = db.get_event_counts_over_time(limit_buckets=12)
    summary = generate_summary(
        metrics=metrics,
        alerts=alerts,
        last_collection_status=settings.get("last_collection_status", "Not Run"),
    )
    health = get_system_health(
        last_collection_at=settings.get("last_collection_at", "Never"),
        last_collection_status=settings.get("last_collection_status", "Not Run"),
        last_collection_message=settings.get("last_collection_message", ""),
    )

    chart_payload = {
        "events_over_time": events_series,
        "severity_distribution": metrics["severity_distribution"],
        "category_distribution": metrics["category_distribution"],
    }

    return render_template(
        "dashboard.html",
        active_page="dashboard",
        metrics=metrics,
        alerts=alerts,
        timeline=timeline,
        summary=summary,
        health=health,
        chart_payload=chart_payload,
    )


@web_bp.route("/alerts")
def alerts_page():
    db = _db()
    severity = request.args.get("severity", "").strip()
    category = request.args.get("category", "").strip()
    status = request.args.get("status", "").strip()
    date_prefix = request.args.get("date", "").strip()

    alerts = db.get_alerts(
        severity=severity or None,
        category=category or None,
        status=status or None,
        date_prefix=date_prefix or None,
        limit=200,
    )
    return render_template(
        "alerts.html",
        active_page="alerts",
        alerts=alerts,
        severities=VALID_SEVERITIES,
        statuses=VALID_ALERT_STATUSES,
        filters={
            "severity": severity,
            "category": category,
            "status": status,
            "date": date_prefix,
        },
    )


@web_bp.route("/alerts/<alert_uid>/status", methods=["POST"])
@csrf_protected
def update_alert_status_route(alert_uid: str):
    db = _db()
    new_status = request.form.get("status", "").strip()
    if new_status not in VALID_ALERT_STATUSES:
        flash("Invalid alert status requested.", "error")
        return redirect(url_for("web.alerts_page"))

    updated = db.update_alert_status(alert_uid, new_status)
    if updated:
        flash(f"Alert {alert_uid} marked as {new_status}.", "success")
    else:
        flash(f"Alert {alert_uid} was not found.", "error")
    return redirect(_safe_redirect_back("web.alerts_page"))


@web_bp.route("/processes")
def processes_page():
    db = _db()
    search = request.args.get("q", "").strip()
    suspicious_only = request.args.get("suspicious") == "1"
    processes = db.get_latest_process_observations(
        suspicious_only=suspicious_only,
        search=search,
        limit=500,
    )
    return render_template(
        "processes.html",
        active_page="processes",
        processes=processes,
        search=search,
        suspicious_only=suspicious_only,
    )


@web_bp.route("/timeline")
def timeline_page():
    db = _db()
    event_type = request.args.get("type", "").strip()
    severity = request.args.get("severity", "").strip()
    entries = build_timeline(
        db,
        limit=100,
        event_type_filter=event_type or None,
        severity_filter=severity or None,
    )
    return render_template(
        "timeline.html",
        active_page="timeline",
        timeline=entries,
        severities=VALID_SEVERITIES,
        filters={"type": event_type, "severity": severity},
    )


@web_bp.route("/system-health")
def system_health_page():
    db = _db()
    settings = db.get_all_settings()
    health = get_system_health(
        last_collection_at=settings.get("last_collection_at", "Never"),
        last_collection_status=settings.get("last_collection_status", "Not Run"),
        last_collection_message=settings.get("last_collection_message", ""),
    )
    rules = db.get_detection_rules()
    return render_template(
        "system_health.html",
        active_page="system_health",
        health=health,
        settings=settings,
        rules=rules,
    )


@web_bp.route("/settings/thresholds", methods=["POST"])
@csrf_protected
def update_thresholds_route():
    db = _db()
    try:
        threshold = int(request.form.get("brute_force_threshold", "5"))
        window_min = int(request.form.get("brute_force_window_minutes", "5"))
        event_limit = int(request.form.get("event_log_limit", "200"))
    except ValueError:
        flash("Threshold values must be valid integers.", "error")
        return redirect(url_for("web.system_health_page"))

    if not (1 <= threshold <= 1000 and 1 <= window_min <= 1440 and 10 <= event_limit <= 5000):
        flash("Configuration values are out of allowed bounds.", "error")
        return redirect(url_for("web.system_health_page"))

    db.set_setting("brute_force_threshold", str(threshold))
    db.set_setting("brute_force_window_minutes", str(window_min))
    db.set_setting("event_log_limit", str(event_limit))
    flash("Detection thresholds updated.", "success")
    return redirect(url_for("web.system_health_page"))


@web_bp.route("/actions/scan", methods=["POST"])
@csrf_protected
def trigger_scan_route():
    db = _db()
    result = run_monitoring_cycle(db, collect_live_logs=True, scan_processes=True)
    if result["log_status"] in ("access_denied", "unsupported_os", "error"):
        flash(
            f"Process scan completed ({result['processes_scanned']} processes, "
            f"{result['suspicious_processes']} flagged). Event Log note: {result['log_message']}",
            "warning",
        )
    else:
        flash(
            f"Scan complete: {result['events_collected']} Event 4625 log(s) checked, "
            f"{result['processes_scanned']} processes scanned, "
            f"{result['alerts_generated']} alert(s) evaluated.",
            "success",
        )
    return redirect(_safe_redirect_back("web.dashboard"))


@web_bp.route("/actions/simulate", methods=["POST"])
@csrf_protected
def trigger_simulation_route():
    db = _db()
    result = load_simulation_scenario(db)
    flash(
        f"Loaded {result['events_loaded']} simulated Event 4625 records; "
        f"evaluated {result['alerts_generated']} brute-force alert(s).",
        "success",
    )
    return redirect(_safe_redirect_back("web.dashboard"))


@web_bp.route("/actions/clear-simulation", methods=["POST"])
@csrf_protected
def clear_simulation_route():
    db = _db()
    db.clear_simulation_data()
    flash("Cleared simulated test events and simulation-generated alerts.", "success")
    return redirect(_safe_redirect_back("web.dashboard"))
