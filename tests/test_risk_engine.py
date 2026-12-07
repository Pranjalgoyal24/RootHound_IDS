"""Tests for risk scoring, alert normalization, and alert deduplication."""

from __future__ import annotations

from analyzer.risk_engine import (
    calculate_risk_score,
    evaluate_and_normalize_alerts,
    normalize_alert,
    score_to_severity,
)


def test_risk_score_and_severity_tiers() -> None:
    assert score_to_severity(15) == "Low"
    assert score_to_severity(45) == "Medium"
    assert score_to_severity(70) == "High"
    assert score_to_severity(90) == "Critical"

    high_score = calculate_risk_score(
        base_severity="High",
        confidence="High",
        mitre_id="T1110.001",
        attempt_count=10,
    )
    assert 85 <= high_score <= 100


def test_normalize_and_deduplicate_alerts() -> None:
    raw = [
        {
            "alert_uid": "RH-BF-001",
            "timestamp": "2026-12-07 12:00:00",
            "category": "Brute Force",
            "title": "Test BF",
            "description": "Repeated failures",
            "severity": "High",
            "confidence": "High",
            "mitre_id": "T1110.001",
            "attempt_count": 6,
        },
        {
            "alert_uid": "RH-BF-001",
            "timestamp": "2026-12-07 12:00:00",
            "category": "Brute Force",
            "title": "Duplicate Test BF",
            "description": "Duplicate",
            "severity": "High",
        },
    ]
    normalized = evaluate_and_normalize_alerts(raw)
    assert len(normalized) == 1
    assert normalized[0]["mitre_name"] == "Brute Force: Password Guessing"
    assert normalized[0]["status"] == "New"

    fallback = normalize_alert(
        {
            "alert_uid": "RH-TEST-2",
            "timestamp": "2026-12-07 12:01:00",
            "severity": "InvalidSeverity",
            "status": "BadStatus",
        }
    )
    assert fallback["severity"] == "Low"
    assert fallback["status"] == "New"
