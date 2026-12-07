"""Rule-based brute-force intrusion detection engine for RootHound IDS 2.0."""

from __future__ import annotations

import hashlib
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from agent.collect_logs import validate_ip
from config import Config


def _parse_ts(ts_value: str) -> datetime | None:
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(ts_value[:19], fmt)
        except (ValueError, TypeError):
            continue
    return None


def _determine_severity(attempt_count: int, threshold: int) -> tuple[str, int, str]:
    """Return (severity, base_score, confidence) strictly from evidence volume."""
    if attempt_count >= max(threshold * 3, 15):
        return "Critical", 90, "High"
    if attempt_count >= max(threshold * 2, 10):
        return "High", 75, "High"
    return "High" if attempt_count >= threshold + 2 else "Medium", 58 if attempt_count < threshold + 2 else 70, "High"


def detect_brute_force(
    events: list[dict[str, Any]],
    threshold: int | None = None,
    window_minutes: int | None = None,
) -> list[dict[str, Any]]:
    """Detect repeated failed logon attempts (Event 4625) within a sliding time window.

    Rules & Safeguards:
    - Defaults to 5 attempts within 5 minutes (configurable).
    - Spread-out attempts (e.g., across hours/days outside window) do NOT trigger.
    - Missing or invalid source IPs are handled safely and never masqueraded as IPs.
    - Avoids duplicate alerts for overlapping events in the same detection window.
    - Never claims compromise succeeded; reports suspected credential-guessing only.
    """
    if not events:
        return []

    eff_threshold = max(
        1, int(threshold if threshold is not None else Config.BRUTE_FORCE_THRESHOLD)
    )
    eff_window = max(
        1,
        int(
            window_minutes
            if window_minutes is not None
            else Config.BRUTE_FORCE_WINDOW_MINUTES
        ),
    )
    window_delta = timedelta(minutes=eff_window)

    # Group failed logon events by validated IP, or by account when IP is unavailable
    grouped: dict[tuple[str, str | None], list[tuple[datetime, dict[str, Any]]]] = defaultdict(list)

    for ev in events:
        if int(ev.get("event_id", 0)) != 4625:
            continue
        dt = _parse_ts(str(ev.get("timestamp", "")))
        if dt is None:
            continue

        valid_ip = validate_ip(ev.get("source_ip"))
        username = (ev.get("username") or "").strip() or None

        if valid_ip is not None:
            group_key = ("IP", valid_ip)
        elif username is not None:
            # Missing IP with known account: track safely without inventing an IP
            group_key = ("ACCOUNT_NO_IP", username)
        else:
            # Neither IP nor username available; cannot attribute safely
            continue

        grouped[group_key].append((dt, ev))

    alerts: list[dict[str, Any]] = []
    seen_alert_uids: set[str] = set()

    for (kind, identifier), items in grouped.items():
        items.sort(key=lambda pair: pair[0])
        n = len(items)
        if n < eff_threshold:
            continue

        i = 0
        while i < n:
            start_dt = items[i][0]
            end_limit = start_dt + window_delta

            j = i
            while j < n and items[j][0] <= end_limit:
                j += 1

            window_slice = items[i:j]
            count = len(window_slice)
            if count >= eff_threshold:
                first_dt = window_slice[0][0]
                last_dt = window_slice[-1][0]
                usernames = sorted(
                    {
                        str(item[1].get("username")).strip()
                        for item in window_slice
                        if item[1].get("username")
                    }
                )
                is_sim = any(
                    item[1].get("source_mode") == "simulation"
                    for item in window_slice
                )

                severity, risk_score, confidence = _determine_severity(
                    count, eff_threshold
                )

                # Deterministic UID per source and 5-minute window bucket
                bucket_epoch = int(first_dt.timestamp()) // (eff_window * 60)
                uid_seed = f"{kind}|{identifier}|{bucket_epoch}|{eff_threshold}|{eff_window}"
                digest = hashlib.sha256(uid_seed.encode("utf-8")).hexdigest()[:14]
                prefix = "SIM-BF" if is_sim else "RH-BF"
                alert_uid = f"{prefix}-{digest}"

                if alert_uid not in seen_alert_uids:
                    seen_alert_uids.add(alert_uid)
                    if kind == "IP":
                        source_label = identifier
                        source_desc = f"source IP {identifier}"
                        target_user_text = (
                            f" targeting account(s): {', '.join(usernames)}"
                            if usernames
                            else ""
                        )
                    else:
                        source_label = f"Unavailable IP (Account: {identifier})"
                        source_desc = f"unavailable source IP for account '{identifier}'"
                        target_user_text = ""

                    explanation = (
                        f"Detected {count} failed logon attempts (Event ID 4625) from "
                        f"{source_desc}{target_user_text} between "
                        f"{first_dt.strftime('%Y-%m-%d %H:%M:%S')} and "
                        f"{last_dt.strftime('%Y-%m-%d %H:%M:%S')} "
                        f"(within {eff_window}-minute window; threshold={eff_threshold}). "
                        f"Note: Failed logon events indicate suspected brute-force or "
                        f"password-guessing attempts and do not confirm unauthorized access."
                    )

                    alerts.append(
                        {
                            "alert_uid": alert_uid,
                            "timestamp": last_dt.strftime("%Y-%m-%d %H:%M:%S"),
                            "category": "Brute Force",
                            "title": f"Suspected Brute-Force Logon Attempts ({source_label})",
                            "description": explanation,
                            "severity": severity,
                            "confidence": confidence,
                            "risk_score": risk_score,
                            "source_info": source_label,
                            "source_ip": identifier if kind == "IP" else None,
                            "usernames": usernames,
                            "attempt_count": count,
                            "window_start": first_dt.strftime("%Y-%m-%d %H:%M:%S"),
                            "window_end": last_dt.strftime("%Y-%m-%d %H:%M:%S"),
                            "rule_name": f"Event 4625 >= {eff_threshold} failures in {eff_window}m",
                            "evidence": (
                                f"{count} Event 4625 failures; "
                                f"window={first_dt.strftime('%H:%M:%S')}–{last_dt.strftime('%H:%M:%S')}; "
                                f"accounts={', '.join(usernames) if usernames else 'Unavailable'}"
                            ),
                            "mitre_id": "T1110.001",
                            "mitre_name": "Brute Force: Password Guessing",
                            "recommendation": (
                                "Verify whether the source host/IP is authorized. Enable or "
                                "tighten Account Lockout Policy, restrict RDP/SMB exposure via "
                                "Windows Defender Firewall, and review successful logons (Event 4624) "
                                "for the targeted account(s)."
                            ),
                            "status": "New",
                        }
                    )

                # Advance past the alerted burst to prevent duplicate alerts for the same window
                i = j
            else:
                i += 1

    return alerts
