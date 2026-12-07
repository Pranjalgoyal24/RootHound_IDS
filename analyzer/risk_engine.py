"""Transparent rule-based risk scoring and alert normalization engine."""

from __future__ import annotations

from typing import Any

from agent.mitre_mapper import get_technique_details
from database.models import VALID_ALERT_STATUSES, VALID_SEVERITIES

SEVERITY_BASE_SCORES = {
    "Low": 20,
    "Medium": 45,
    "High": 70,
    "Critical": 90,
}

CONFIDENCE_ADJUSTMENT = {
    "Low": -5,
    "Medium": 0,
    "High": 5,
}


def score_to_severity(score: int) -> str:
    """Map numeric risk score (0-100) to standard severity tier."""
    if score >= 85:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 35:
        return "Medium"
    return "Low"


def calculate_risk_score(
    base_severity: str,
    confidence: str = "Medium",
    mitre_id: str | None = None,
    attempt_count: int = 1,
) -> int:
    """Compute a transparent, deterministic risk score (0-100)."""
    score = SEVERITY_BASE_SCORES.get(base_severity, 25)
    score += CONFIDENCE_ADJUSTMENT.get(confidence, 0)
    if mitre_id:
        score += 5
    if attempt_count >= 10:
        score += 10
    elif attempt_count >= 5:
        score += 5
    return max(0, min(100, score))


def normalize_alert(raw_alert: dict[str, Any]) -> dict[str, Any]:
    """Ensure every alert conforms to the canonical RootHound alert schema."""
    severity = raw_alert.get("severity", "Low")
    if severity not in VALID_SEVERITIES:
        severity = "Low"

    confidence = raw_alert.get("confidence", "Medium")
    if confidence not in ("Low", "Medium", "High"):
        confidence = "Medium"

    mitre_id = raw_alert.get("mitre_id")
    mitre_name = raw_alert.get("mitre_name")
    if mitre_id and not mitre_name:
        meta = get_technique_details(mitre_id)
        if meta:
            mitre_name = meta["name"]

    risk_score = raw_alert.get("risk_score")
    if risk_score is None:
        risk_score = calculate_risk_score(
            base_severity=severity,
            confidence=confidence,
            mitre_id=mitre_id,
            attempt_count=int(raw_alert.get("attempt_count", 1)),
        )
    else:
        risk_score = max(0, min(100, int(risk_score)))

    # Keep severity consistent with computed risk score if not explicitly higher
    derived_severity = score_to_severity(risk_score)
    if VALID_SEVERITIES.index(derived_severity) > VALID_SEVERITIES.index(severity):
        severity = derived_severity

    status = raw_alert.get("status", "New")
    if status not in VALID_ALERT_STATUSES:
        status = "New"

    return {
        "alert_uid": str(raw_alert["alert_uid"]),
        "timestamp": str(raw_alert["timestamp"]),
        "category": str(raw_alert.get("category") or "Security Anomaly"),
        "title": str(raw_alert.get("title") or "Security Alert"),
        "description": str(raw_alert.get("description") or ""),
        "severity": severity,
        "confidence": confidence,
        "risk_score": risk_score,
        "source_info": str(raw_alert.get("source_info") or "Local Host"),
        "evidence": str(raw_alert.get("evidence") or ""),
        "mitre_id": mitre_id,
        "mitre_name": mitre_name,
        "rule_name": str(raw_alert.get("rule_name") or "Rule-Based Detection"),
        "recommendation": str(
            raw_alert.get("recommendation")
            or "Investigate the source activity and verify system integrity."
        ),
        "status": status,
    }


def evaluate_and_normalize_alerts(
    raw_alerts: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Normalize and deduplicate alerts by alert_uid."""
    seen: set[str] = set()
    normalized: list[dict[str, Any]] = []
    for alert in raw_alerts:
        item = normalize_alert(alert)
        if item["alert_uid"] not in seen:
            seen.add(item["alert_uid"])
            normalized.append(item)
    return normalized
