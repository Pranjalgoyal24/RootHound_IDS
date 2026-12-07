"""Process analysis and alert construction for RootHound IDS 2.0."""

from __future__ import annotations

import hashlib
from typing import Any, Iterable

from agent.process_scanner import scan_suspicious_processes


def analyze_processes(
    process_records: Iterable[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run process scanning once and build structured alert objects for suspicious hits."""
    scan_result = scan_suspicious_processes(process_records=process_records)
    alerts: list[dict[str, Any]] = []

    for proc in scan_result["suspicious_processes"]:
        # Raise formal alerts for Medium/High/Critical contextual findings;
        # Low-severity path-only observations remain visible in process monitoring.
        if proc["severity"] in ("Info", "Low"):
            continue

        uid_seed = f"{proc['name'].lower()}|{proc['pid']}|{proc['cmdline']}|{proc['severity']}"
        alert_uid = "RH-PROC-" + hashlib.sha256(uid_seed.encode("utf-8")).hexdigest()[:14]

        recommendation = (
            "Inspect the parent process, verify executable digital signature, and confirm "
            "whether the command line corresponds to authorized administrative activity."
        )
        if proc.get("mitre_id") == "T1059.001":
            recommendation = (
                "Decode any Base64 script content safely in an isolated viewer, enable "
                "PowerShell Script Block Logging (Event 4104), and verify user authorization."
            )
        elif proc.get("mitre_id") == "T1003":
            recommendation = (
                "Isolate host immediately if unauthorized, verify Credential Guard / LSA "
                "protection status, and rotate potentially exposed credentials."
            )

        alerts.append(
            {
                "alert_uid": alert_uid,
                "timestamp": proc["timestamp"],
                "category": "Suspicious Process",
                "title": f"Suspicious Process Behavior: {proc['name']} (PID {proc['pid']})",
                "description": proc["explanation"],
                "severity": proc["severity"],
                "confidence": proc["confidence"],
                "risk_score": proc["risk_score"],
                "source_info": f"{proc['name']} (PID: {proc['pid']}, PPID: {proc.get('ppid')})",
                "evidence": (
                    f"Exe: {proc.get('exe_path') or 'Unavailable'} | "
                    f"Cmd: {proc.get('cmdline') or 'Unavailable'} | "
                    f"Indicators: {'; '.join(proc['indicators'])}"
                ),
                "mitre_id": proc.get("mitre_id"),
                "mitre_name": proc.get("mitre_name"),
                "rule_name": "Contextual Process Behavior Analysis",
                "recommendation": recommendation,
                "status": "New",
            }
        )

    scan_result["alerts"] = alerts
    return scan_result
