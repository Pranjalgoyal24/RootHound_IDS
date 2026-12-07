# RootHound IDS 2.0 — Windows-Based Host Intrusion Detection & Security Monitoring System

**Course Alignment:** CSSF4017P – OS, Application & Cloud Security (Semester VII, PBL Assignment 2)  
**Track:** Track A – Unit I: OS Administration, Troubleshooting, Hardening, Monitoring, and Backup  
**Repository:** `https://github.com/Pranjalgoyal24/RootHound_IDS`

---

## 1. Project Overview

**RootHound IDS 2.0** is a modular, local-first Windows Host-based Intrusion Detection System (HIDS) written in Python. It combines Windows Security Event Log monitoring, contextual running-process analysis, evidence-based MITRE ATT&CK mapping, rule-based risk scoring, persistent SQLite storage, and a dark SOC-inspired Flask web dashboard.

## 2. Problem Statement

Standard Windows workstations generate high volumes of authentication and process telemetry that remain buried inside Event Viewer and Task Manager without automated correlation. Conversely, naive script-based detectors generate excessive false positives by flagging legitimate OS tools (`cmd.exe`, `powershell.exe`, `whoami.exe`) by name alone, or miss time-window correlation when detecting brute-force password guessing.

## 3. Project Objectives

- Monitor Windows Security Event Logs (Event ID `4625` – Failed Logon) safely with proper privilege error handling and resource cleanup.
- Detect credential brute-force bursts using configurable sliding time windows rather than naive lifetime counts.
- Inspect running processes via `psutil` using contextual behavioral rules rather than binary-name-only alerts.
- Map confirmed behavioral indicators to accurate MITRE ATT&CK Enterprise techniques.
- Persist events, process snapshots, alerts, and configuration locally in SQLite.
- Provide a clean, responsive, security-hardened Flask SOC dashboard and JSON API.
- Validate all detection logic and persistence through automated `pytest` tests and safe simulation scenarios.

## 4. Features

- **Windows Security Log Collector (`agent/collect_logs.py`):** Structured parsing of Event ID `4625` (username, validated IPv4/IPv6 source IP, logon type, workstation, failure reason), configurable read limit and lookback window, handle cleanup, and graceful handling of non-admin (`WinError 1314`) or non-Windows environments.
- **Safe Simulation Mode:** Generates deterministic dummy Event ID `4625` scenarios so brute-force detection and dashboard triage can be demonstrated without Administrator rights or real unauthorized login attempts.
- **Sliding-Window Brute-Force Engine (`analyzer/detect_intrusion.py`):** Default threshold of `5` failed attempts within `5` minutes (configurable via System Health UI), deduplicated per burst window.
- **Contextual Process Monitor (`agent/process_scanner.py`):** Evaluates command-line flags, executable paths, Office/browser parent-child spawns, LOLBin abuse (`certutil`, `mshta`, `rundll32`, `regsvr32`, `wmic`), and credential-tool signatures while redacting sensitive CLI arguments.
- **Evidence-Based MITRE ATT&CK Integration (`agent/mitre_mapper.py`):** Links alerts and suspicious processes to official MITRE ATT&CK techniques only when behavioral evidence exists.
- **Centralized Risk Engine (`analyzer/risk_engine.py`):** Deterministic 0–100 scoring across `Low`, `Medium`, `High`, and `Critical` tiers with remediation recommendations.
- **SOC Web Dashboard (`templates/`, `web/`):** Five views — Overview (with Canvas charts), Alerts Management (filtering + Acknowledge/Resolve triage), Process Monitoring, Security Timeline, and System Health & Rules.

## 5. Architecture

See [ARCHITECTURE.md](ARCHITECTURE.md) for the complete layered architecture diagram, data flow, SQLite schema, and threat analysis.

```text
roothound/
├── agent/          # collect_logs.py, process_scanner.py, mitre_mapper.py, system_monitor.py, live_process_monitor.py
├── analyzer/       # detect_intrusion.py, process_analyzer.py, risk_engine.py, timeline.py, summary_engine.py, pipeline.py
├── database/       # db.py, models.py (SQLite persistence)
├── web/            # routes.py, api.py, security.py, app.py (compat shim)
├── templates/      # base.html, dashboard.html, alerts.html, processes.html, timeline.html, system_health.html
├── static/         # css/style.css, js/dashboard.js, images/roothound-mark.svg
├── tests/          # test_log_detection.py, test_process_detection.py, test_risk_engine.py, test_api.py
├── data/           # Local SQLite database (created automatically)
├── logs/           # Local operational log file (created automatically)
├── reports/        # Local report exports directory
├── app.py          # Main Flask application factory & runner
├── config.py       # Configuration & logging setup
├── requirements.txt
├── PROJECT_AUDIT.md
├── ARCHITECTURE.md
└── TESTING_REPORT.md
```

## 6. Technology Stack

- **Language:** Python 3.12+
- **Web Framework:** Flask (`2.3+`)
- **System & Process Telemetry:** `psutil`
- **Windows Event Log API:** `pywin32` (`win32evtlog`)
- **Database:** SQLite3 (Python standard library)
- **Visualizations:** Local HTML5 Canvas chart renderer (`static/js/dashboard.js`, zero external CDN dependency)
- **Testing:** `pytest`

## 7. Installation Instructions (Windows PowerShell)

```powershell
# 1. Navigate into the project directory
cd "c:\Users\PRIYANJAL GOYAL\Downloads\RootHound_Full_Updated\roothound"

# 2. (Optional) Create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

## 8. Dependency Installation

```powershell
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
# Install pytest if running automated tests
python -m pip install pytest
```

## 9. Database Setup

No manual database migration step is required. SQLite (`data\roothound.db`) is automatically initialized on first run by `DatabaseManager.init_db()`, creating all five tables (`security_events`, `process_observations`, `alerts`, `detection_rules`, `app_settings`) and default detection rules.

## 10. Application Execution

Run from the `roothound` directory:

```powershell
# Standard execution (Process monitoring + Safe Simulation Mode)
python app.py
```

For **live Windows Security Event Log collection** (Event ID `4625`), open **PowerShell as Administrator** and run:

```powershell
python app.py
```

*(Backwards-compatible entry point `python web\app.py` also launches the same server.)*

## 11. Dashboard Access

Open a browser locally at:

- `http://127.0.0.1:5000/` — Overview Dashboard
- `http://127.0.0.1:5000/alerts` — Alerts & Triage
- `http://127.0.0.1:5000/processes` — Process Monitoring
- `http://127.0.0.1:5000/timeline` — Security Timeline
- `http://127.0.0.1:5000/system-health` — System Health & Detection Thresholds

*(The server binds to `127.0.0.1` by default with `debug=False` so the monitoring interface is never exposed externally.)*

## 12. Testing Instructions

Run the complete automated test suite:

```powershell
python -m pytest -v
```

See [TESTING_REPORT.md](TESTING_REPORT.md) for the recorded test results (16/16 passing tests).

## 13. Sample Detection Demonstrations

1. **Non-Admin / Safe Lab Demonstration:**
   - Start `python app.py` and open `http://127.0.0.1:5000/`.
   - Click **Load Safe Test Scenario** on the Overview Dashboard.
   - RootHound inserts 8 simulated Event `4625` records (6 rapid failures from `198.51.100.42` within 3 minutes and 2 isolated failures from `203.0.113.15`).
   - Verify **1 Brute Force alert** (`T1110.001`) is created for `198.51.100.42`, while the 2 isolated failures do not trigger false alerts.
   - Navigate to `/alerts` to filter, **Acknowledge**, and **Resolve** the alert, then restart the app to verify SQLite persistence.
2. **Live Process Inspection:**
   - Click **Run Live Host Scan** to inspect live running Windows processes via `psutil` and verify benign system binaries (`cmd.exe`, `whoami.exe`) are not falsely escalated.

## 14. Limitations

- **Privilege Requirement for Live Security Logs:** Windows restricts reading the `Security` event log (`WinError 1314`) to elevated Administrator accounts or members of the *Event Log Readers* group.
- **Primary Event Scope:** Live Event Log collection currently targets Event ID `4625` (failed logons); successful logons (`4624`) and process-creation audit logs (`4688`) are not collected yet (active processes are monitored via `psutil` instead).
- **Rule-Based Detection:** Detection relies on deterministic rules and thresholds; encrypted/kernel-level rootkits or novel zero-day binaries without suspicious command-line/path indicators are outside scope.
- **No Automated Response:** RootHound is strictly a defensive monitoring tool and does not kill processes or modify firewall rules automatically.

## 15. Future Scope

- Collect additional Windows Event IDs (`4624` successful logon correlation, `4688` process creation, `4720` user account creation, and USB driver events from `Microsoft-Windows-DriverFrameworks-UserMode/Operational`).
- Add scheduled background polling threads or Windows Service integration.
- Export signed PDF/CSV incident reports to `reports/`.
- Add Windows Authenticode signature verification for executables running outside `System32`.

## 16. References

1. Microsoft Learn — *Event ID 4625: An account failed to log on*: https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625
2. MITRE ATT&CK Enterprise Matrix: https://attack.mitre.org/
3. MITRE ATT&CK `T1110.001` — *Brute Force: Password Guessing*: https://attack.mitre.org/techniques/T1110/001/
4. MITRE ATT&CK `T1059` — *Command and Scripting Interpreter*: https://attack.mitre.org/techniques/T1059/
5. MITRE ATT&CK `T1218` — *System Binary Proxy Execution*: https://attack.mitre.org/techniques/T1218/
6. `psutil` Documentation: https://psutil.readthedocs.io/
7. Flask Documentation: https://flask.palletsprojects.com/
