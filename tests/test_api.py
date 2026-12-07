"""Integration tests for Flask dashboard routes, JSON APIs, CSRF, and DB persistence."""

from __future__ import annotations

import re
from pathlib import Path

from app import create_app


def _extract_csrf_token(html_text: str) -> str:
    match = re.search(r'<meta name="csrf-token" content="([^"]+)">', html_text)
    assert match is not None, "CSRF meta tag not found in HTML response"
    return match.group(1)


def test_09_dashboard_pages_and_api_endpoints(client) -> None:
    """TEST 9: Dashboard HTML routes and JSON API return accurate stored data."""
    # All primary pages must return HTTP 200 without crashing on empty DB
    for route in ("/", "/alerts", "/processes", "/timeline", "/system-health"):
        resp = client.get(route)
        assert resp.status_code == 200, f"Route {route} failed with {resp.status_code}"

    # Verify CSRF protection rejects POST without token
    no_csrf = client.post("/api/simulate")
    assert no_csrf.status_code == 403

    # Fetch CSRF token from session via GET /
    home_resp = client.get("/")
    csrf = _extract_csrf_token(home_resp.get_data(as_text=True))

    # Load safe simulation data via API
    sim_resp = client.post(
        "/api/simulate",
        headers={"X-CSRFToken": csrf},
    )
    assert sim_resp.status_code == 200
    sim_data = sim_resp.get_json()
    assert sim_data["events_loaded"] == 8
    assert sim_data["alerts_generated"] == 1

    # Check /api/overview reflects real stored counts
    overview = client.get("/api/overview").get_json()
    assert overview["metrics"]["total_events"] == 8
    assert overview["metrics"]["failed_logons"] == 8
    assert overview["metrics"]["active_alerts"] == 1

    # Check /api/alerts and acknowledge the alert
    alerts_payload = client.get("/api/alerts").get_json()
    assert alerts_payload["count"] == 1
    alert_uid = alerts_payload["alerts"][0]["alert_uid"]
    assert alerts_payload["alerts"][0]["status"] == "New"

    ack_resp = client.post(
        f"/api/alerts/{alert_uid}/status",
        json={"status": "Acknowledged"},
        headers={"X-CSRFToken": csrf},
    )
    assert ack_resp.status_code == 200
    assert ack_resp.get_json()["status"] == "Acknowledged"

    # Check timeline and health APIs
    timeline_payload = client.get("/api/timeline").get_json()
    assert timeline_payload["count"] >= 2

    health_payload = client.get("/api/health").get_json()
    assert "cpu_percent" in health_payload
    assert "ram_percent" in health_payload
    assert "disk_percent" in health_payload


def test_10_database_persistence_across_app_restart(tmp_path: Path) -> None:
    """TEST 10: Events and alerts remain persisted in SQLite after app restart."""
    db_path = tmp_path / "persistent_roothound.db"

    # First app instance: load simulated data and resolve alert
    app_one = create_app({"TESTING": True, "DATABASE_PATH": db_path})
    with app_one.test_client() as c1:
        csrf = _extract_csrf_token(c1.get("/").get_data(as_text=True))
        res = c1.post("/api/simulate", headers={"X-CSRFToken": csrf})
        assert res.status_code == 200
        alert_uid = c1.get("/api/alerts").get_json()["alerts"][0]["alert_uid"]
        c1.post(
            f"/api/alerts/{alert_uid}/status",
            json={"status": "Resolved"},
            headers={"X-CSRFToken": csrf},
        )

    # Second brand-new app instance pointing at the same SQLite database
    app_two = create_app({"TESTING": True, "DATABASE_PATH": db_path})
    with app_two.test_client() as c2:
        overview = c2.get("/api/overview").get_json()
        assert overview["metrics"]["total_events"] == 8
        assert overview["metrics"]["active_alerts"] == 0

        alerts = c2.get("/api/alerts?status=Resolved").get_json()
        assert alerts["count"] == 1
        assert alerts["alerts"][0]["alert_uid"] == alert_uid
