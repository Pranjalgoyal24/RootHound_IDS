# RootHound IDS 2.0 — System Architecture & Threat Analysis

## 1. Architectural Overview

RootHound IDS 2.0 separates **telemetry collection**, **detection & risk analysis**, **local SQLite persistence**, and **web presentation** into distinct layers:

```text
+-------------------------------------------------------------------+
|                        Presentation Layer                         |
|   web/routes.py (HTML)   |   web/api.py (JSON)   |   templates/   |
|   web/security.py (CSRF tokens & defensive HTTP security headers) |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|                        Orchestration Layer                        |
|             analyzer/pipeline.py (run_monitoring_cycle)           |
|  analyzer/timeline.py        |        analyzer/summary_engine.py  |
+---------------------------------+---------------------------------+
                                  |
          +-----------------------+-----------------------+
          v                                               v
+------------------------+                     +--------------------+
|   Collection Agents    |                     |  Detection & Risk  |
| agent/collect_logs.py  |                     | detect_intrusion   |
| agent/process_scanner  | ------------------> | process_analyzer   |
| agent/system_monitor   |                     | risk_engine.py     |
| agent/mitre_mapper.py  |                     +---------+----------+
+------------------------+                               |
                                                         v
                                               +--------------------+
                                               |   SQLite Storage   |
                                               | database/db.py     |
                                               | database/models.py |
                                               +--------------------+
```

---

## 2. Directory Structure

| Path | Responsibility |
| :--- | :--- |
| `app.py` | Flask application factory (`create_app`) and local server entry point (`127.0.0.1:5000`, `debug=False`) |
| `config.py` | Runtime paths, configurable thresholds, CSPRNG secret key fallback, structured logging |
| `agent/collect_logs.py` | Windows Event ID `4625` collector via `pywin32`, IP validator, safe handle closing, simulation generator |
| `agent/process_scanner.py` | `psutil` process enumerator, CLI secret redaction, contextual rule evaluation |
| `agent/mitre_mapper.py` | Evidence-based MITRE ATT&CK Enterprise lookup catalog |
| `agent/system_monitor.py` | OS, CPU, RAM, disk, uptime, and log-collection readiness telemetry |
| `agent/live_process_monitor.py` | Optional CLI continuous monitor wrapper |
| `analyzer/detect_intrusion.py` | Sliding time-window Event `4625` brute-force detector |
| `analyzer/process_analyzer.py` | Converts contextual process hits (`Medium+`) into structured alerts |
| `analyzer/risk_engine.py` | Deterministic 0–100 scoring, severity mapping, canonical alert normalization & deduplication |
| `analyzer/timeline.py` | Unified chronological feed from stored events, processes, and alerts |
| `analyzer/summary_engine.py` | Real-data summary bullet generator |
| `analyzer/pipeline.py` | Single-pass monitoring cycle & safe simulation loader |
| `database/models.py` | SQLite DDL (`security_events`, `process_observations`, `alerts`, `detection_rules`, `app_settings`) |
| `database/db.py` | Parameterized SQLite CRUD, aggregations, and duplicate suppression |
| `web/security.py` | Per-session CSRF validation and HTTP security headers (`CSP`, `X-Frame-Options`, `nosniff`) |
| `web/routes.py` | Multi-page SOC views (`/`, `/alerts`, `/processes`, `/timeline`, `/system-health`) |
| `web/api.py` | JSON endpoints (`/api/overview`, `/api/alerts`, `/api/processes`, `/api/timeline`, `/api/health`, `/api/scan`, `/api/simulate`) |
| `web/app.py` | Backwards-compatible launcher shim |
| `static/` & `templates/` | Dark SOC theme CSS, offline-safe HTML5 Canvas charts JS, and Jinja2 templates |
| `tests/` | Automated `pytest` unit & integration test suite |

---

## 3. Data Flow & Detection Pipeline

1. **Event Collection (`agent/collect_logs.py`):**
   - On Windows with appropriate privileges, opens the `Security` event log using `win32evtlog.OpenEventLog`, reads backwards within the configured lookback window, parses Event ID `4625` `StringInserts` safely, validates source IPs with `ipaddress.ip_address()`, and always closes the handle in `finally`.
   - Computes a deterministic `event_uid` (SHA-256) so repeated scans do not duplicate existing log records in SQLite.
   - If run without Administrator privileges (`WinError 1314` / `5`) or on non-Windows hosts, returns a structured status (`access_denied` / `unsupported_os`) rather than crashing.
2. **Brute-Force Correlation (`analyzer/detect_intrusion.py`):**
   - Queries stored Event `4625` rows, groups by validated source IP (or account when IP is unavailable), sorts timestamps, and evaluates a sliding window (`default: >= 5 attempts in 5 minutes`).
   - Spread-out typos across days remain below threshold and do not trigger alerts.
3. **Contextual Process Analysis (`agent/process_scanner.py`, `analyzer/process_analyzer.py`):**
   - Enumerates running processes via `psutil`, correlates `ppid` -> parent process name, redacts CLI credential arguments, and scores contextual indicators (encoded PowerShell, LOLBin download/proxy flags, Temp/AppData execution, Office->shell parent chains, offensive tool signatures).
   - Normal Windows utilities (`cmd.exe`, `powershell.exe`, `whoami.exe`) in standard paths with ordinary arguments are recorded as `Info` and never escalated.
4. **MITRE ATT&CK & Risk Engine (`agent/mitre_mapper.py`, `analyzer/risk_engine.py`):**
   - Assigns MITRE ATT&CK IDs strictly when supporting behavioral evidence is present.
   - Normalizes alerts with numeric risk scores (0–100), severity tiers, remediation guidance, and deterministic `alert_uid` keys.

---

## 4. Database Schema (SQLite)

- **`security_events`**: Unique `event_uid`, `event_id`, `timestamp`, `username`, `source_ip`, `logon_type`, `workstation`, `failure_reason`, `raw_summary`, `source_mode`, `created_at`.
- **`process_observations`**: Unique `observation_uid`, `scan_id`, `timestamp`, `pid`, `ppid`, `name`, `exe_path`, `cmdline`, `username`, `create_time`, `is_suspicious`, `severity`, `confidence`, `indicators_json`, `mitre_id`, `mitre_name`, `explanation`.
- **`alerts`**: Unique `alert_uid`, `timestamp`, `category`, `title`, `description`, `severity`, `confidence`, `risk_score`, `source_info`, `evidence`, `mitre_id`, `mitre_name`, `rule_name`, `recommendation`, `status` (`New`, `Acknowledged`, `Resolved`), `updated_at`.
- **`detection_rules`**: Seeded rule definitions and parameters.
- **`app_settings`**: Persisted threshold settings and collection status metadata.

---

## 5. Security Controls & Threat Analysis

| Threat / Risk | Mitigation Implemented in RootHound IDS 2.0 |
| :--- | :--- |
| **SQL Injection** | Every SQLite query uses parameterized `?` bindings (`database/db.py`). |
| **Cross-Site Request Forgery (CSRF)** | Session-bound CSPRNG tokens verified with `hmac.compare_digest` on all state-changing `POST` routes and APIs (`web/security.py`). |
| **Cross-Site Scripting (XSS) / Clickjacking** | Jinja2 autoescaping enabled; strict `Content-Security-Policy` (`'self'`), `X-Frame-Options: DENY`, and `X-Content-Type-Options: nosniff`. |
| **Remote Exposure / Debug RCE** | Binds to `127.0.0.1:5000` by default with `debug=False` (Werkzeug debugger disabled). |
| **Credential / PII Leakage** | CLI password/token flags redacted prior to storage; no external telemetry uploads; no hardcoded secrets. |
| **False Positive Fatigue** | Contextual scoring & sliding time windows prevent benign utilities or isolated typos from generating High/Critical alerts. |
