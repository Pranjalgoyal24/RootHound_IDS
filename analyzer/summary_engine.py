"""Security summary generator backed by real stored metrics."""

from __future__ import annotations

from typing import Any


def generate_summary(
    metrics: dict[str, Any],
    alerts: list[dict[str, Any]],
    last_collection_status: str = "Not Run",
) -> list[str]:
    """Generate accurate, evidence-based summary statements from stored state."""
    summary: list[str] = []

    total_events = metrics.get("total_events", 0)
    failed_logons = metrics.get("failed_logons", 0)
    suspicious_procs = metrics.get("suspicious_processes", 0)
    active_alerts = metrics.get("active_alerts", 0)
    high_crit = metrics.get("high_critical_alerts", 0)

    if total_events > 0:
        summary.append(
            f"{total_events} security event(s) stored ({failed_logons} failed logon Event 4625 record(s))."
        )
    else:
        summary.append(
            f"No security events stored yet (Log collection status: {last_collection_status})."
        )

    if active_alerts > 0:
        summary.append(
            f"{active_alerts} active security alert(s) requiring review "
            f"({high_crit} High/Critical)."
        )
    else:
        summary.append("No active unresolved security alerts.")

    if suspicious_procs > 0:
        summary.append(
            f"{suspicious_procs} process(es) in the latest scan exhibited contextual risk indicators."
        )
    elif metrics.get("total_processes", 0) > 0:
        summary.append(
            f"Latest scan inspected {metrics['total_processes']} running process(es) with no contextual anomalies."
        )

    mitre_ids = sorted(
        {
            f"{a['mitre_id']} ({a['mitre_name']})"
            for a in alerts
            if a.get("mitre_id") and a.get("status") != "Resolved"
        }
    )
    if mitre_ids:
        summary.append(
            f"Evidence-backed MITRE ATT&CK mappings active: {', '.join(mitre_ids)}."
        )

    return summary
