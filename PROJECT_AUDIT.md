# RootHound IDS — Phase 1 Project Audit

**Audit Date:** 2026-12-07  
**Repository:** `RootHound_IDS` (`roothound/`)  
**Target Platform:** Windows 10 / Windows 11 (Python 3.12)

---

## 1. Existing Inventory Inspected

Every file in the original repository was read and verified:

| File | Role | Status |
| :--- | :--- | :--- |
| `README.md` | Single-line title (`# RootHound_IDS`) | Incomplete |
| `agent/collect_logs.py` | Reads Windows `Security` event log for Event ID `4625` via `win32evtlog` | Functional only as Administrator; crashes otherwise |
| `agent/process_scanner.py` | Iterates processes with `psutil`, checks hardcoded whitelist, keywords, paths, and MITRE map | Flawed logic (whitelist & deduplication issues) |
| `agent/mitre_mapper.py` | Static 9-item dictionary mapping process names to MITRE ATT&CK strings | Name-only matching without behavioral evidence |
| `agent/live_process_monitor.py` | Infinite CLI loop printing suspicious process names or Temp/AppData paths | Unintegrated; crashes on `None` executable paths |
| `analyzer/detect_intrusion.py` | Groups Event ID `4625` logs by naive IP heuristic and flags `>= 3` failures | Broken IP extraction; no sliding time window |
| `analyzer/process_analyzer.py` | Calls `scan_suspicious_processes()` | Bug: calls scanner twice |
| `analyzer/timeline.py` | Filters Event `4625` logs and returns latest 20 entries | Keyword mismatch; fragile `StringInserts` handling |
| `analyzer/summary_engine.py` | Formats summary strings from alerts, USB logs, processes, MITRE matches | References unimplemented `usb_logs` |
| `web/app.py` | Flask entry point serving `GET /` with `debug=True` | Crashes with HTTP 500 without Admin privileges |
| `templates/dashboard.html` | Single HTML template with inline CSS | Layout bug on last section; displays unpopulated `usb_logs` |

---

## 2. Verification of Existing Application Execution

Testing `web/app.py` with Flask's test client (`Python 3.12.1`, `Flask 2.3.0`, `psutil 5.9.8`, `pywin32 306`) under a standard non-elevated user session produced:

- `APP_IMPORT_OK` (module imports succeed when executed from `roothound/`)
- `GET /` -> **HTTP 500 Internal Server Error**:
  ```text
  pywintypes.error: (1314, 'OpenEventLogW', 'A required privilege is not held by the client.')
  ```
- Because `web/app.py` executes `detect_brute_force()` -> `collect_logs()` directly inside the request handler without exception handling or fallback, the dashboard is completely unusable without Administrator elevation and cannot run on non-Windows hosts.

---

## 3. Verified Bugs Discovered

1. **Duplicate process scan (`analyzer/process_analyzer.py`, lines 4–6):**
   `analyze_processes()` executes `raw_logs, mitre_matches = scan_suspicious_processes()` and immediately calls `return scan_suspicious_processes()`, performing the entire process enumeration twice and discarding the first result.
2. **Unhandled Event Log permission & OS errors (`agent/collect_logs.py`, lines 1–19):**
   `win32evtlog.OpenEventLog('localhost', 'Security')` raises `pywintypes.error` (1314 / Access Denied) for non-admin users and fails to import on non-Windows OSes.
3. **Unclosed Windows Event Log handle (`agent/collect_logs.py`, lines 7–19):**
   `win32evtlog.CloseEventLog(handle)` is never called, leaking the handle on every call.
4. **Duplicate Event Log reads per HTTP request (`web/app.py`, lines 15–17):**
   `detect_brute_force()` and `build_timeline()` each call `collect_logs()` independently on every `GET /` request.
5. **Broken IP extraction & missing time window (`analyzer/detect_intrusion.py`, lines 10–31):**
   - `if s.count('.') == 3: ip = s` matches any string with three dots (e.g., FQDNs or version strings) and overwrites earlier matches rather than validating IPv4/IPv6 addresses or reading Event 4625's source network address field.
   - Any IP with `>= 3` failures across the entire 50-event backlog triggers a brute-force alert regardless of time span (e.g., 3 typos over several weeks).
6. **Whitelist contradicts MITRE mapping (`agent/process_scanner.py` vs `agent/mitre_mapper.py`):**
   `cmd.exe` is included in `WHITELIST` (`process_scanner.py` line 6), so it is skipped at line 30–31 before `map_process_to_mitre(name)` runs—making the `"cmd.exe"` entry in `MITRE_MAP` unreachable. Conversely, `powershell.exe` is not whitelisted, so *every* benign PowerShell instance is flagged solely by process name.
7. **Over-aggressive MITRE deduplication (`agent/process_scanner.py`, lines 43–51):**
   `seen_mitre_keys` deduplicates by `(name.lower(), mitre)`, hiding subsequent malicious invocations of the same executable (e.g., a second `powershell.exe` with an encoded payload).
8. **`AttributeError` in `agent/live_process_monitor.py` (lines 14–24):**
   `proc.info.get('exe', '')` returns `None` (not `''`) when `psutil` lacks permission to inspect `exe`, causing `exe.lower()` on line 23 to raise `AttributeError` (which is not caught by `except (psutil.NoSuchProcess, psutil.AccessDenied)`).
9. **Timeline keyword/event mismatch (`analyzer/timeline.py`, lines 11–38):**
   `collect_logs()` only returns Event ID `4625`, yet `timeline.py` looks for `cmd.exe`, `powershell`, and general logon activity—events that belong to other Windows Event IDs (`4624`, `4688`) and are never fetched. Also, `" ".join(event.StringInserts)` raises `TypeError` if `StringInserts` is `None`.
10. **Disconnected USB feature & missing static directory (`web/app.py`, `templates/dashboard.html`):**
    `dashboard.html` and `summary_engine.py` expect `usb_logs`, but `web/app.py` hardcodes `[]` and omits `usb_logs` from `render_template()`. `app.py` also configures `static_folder="../static"`, which does not exist.
11. **Broken HTML container closing (`templates/dashboard.html`, lines 178–190):**
    `</div>` closes `.container` before the "System Analysis Summary" `.section`, causing that card to render outside the `1000px` centered container.
12. **Insecure Flask configuration (`web/app.py`, line 32):**
    `app.run(debug=True)` enables the Werkzeug interactive debugger unconditionally.

---

## 4. Missing Features & Architectural Gaps

- **No persistent storage:** No SQLite database; every page refresh re-scans everything ephemerally with no alert history, status workflow (`New` / `Acknowledged` / `Resolved`), or deduplication across restarts.
- **No configuration management:** Thresholds, lookback windows, limits, and paths are hardcoded across modules.
- **No centralized Risk & Alert Engine:** No severity scoring (`Low`, `Medium`, `High`, `Critical`), confidence levels, or structured remediation guidance.
- **No evidence-based MITRE ATT&CK mapping:** Current mapping triggers purely on binary name rather than observed behavior.
- **No safe simulation / dummy-data mode:** Impossible to test or demonstrate brute-force detection without administrative privileges or generating real failed logins.
- **No System Health telemetry:** No OS, CPU, RAM, disk, or monitoring-service health view.
- **No JSON APIs, multi-page SOC views, or CSRF protection.**
- **No `requirements.txt`, `.gitignore`, or automated test suite (`tests/`).**

---

## 5. Existing Dependencies Observed

Verified installed in the local Python 3.12.1 environment:
- `Flask == 2.3.0` (with `Werkzeug 2.3.0`, `Jinja2 3.1.6`)
- `psutil == 5.9.8`
- `pywin32 == 306` (Windows-only; provides `win32evtlog`)
- `pytest == 9.1.1` (dev/testing)
- Python standard library: `sqlite3`, `ipaddress`, `datetime`, `hmac`, `hashlib`, `secrets`, `platform`, `logging`

---

## 6. Recommended Fixes & Implementation Priorities

1. **Priority 1 (Foundation & Config):** Add `config.py`, `requirements.txt`, `.gitignore`, and SQLite schema/persistence (`database/db.py`, `database/models.py`).
2. **Priority 2 (Core Detection):** Fix `agent/collect_logs.py` (structured Event 4625 parsing, handle closing, safe error handling, simulation generator), `analyzer/detect_intrusion.py` (sliding time window, IP validation, no false claims), `agent/process_scanner.py` + `analyzer/process_analyzer.py` (contextual rules, fix double call, fix `live_process_monitor.py`).
3. **Priority 3 (Intelligence & Risk):** Upgrade `agent/mitre_mapper.py` (evidence-based mapping), add `analyzer/risk_engine.py`, `agent/system_monitor.py`, and upgrade `analyzer/timeline.py` + `analyzer/summary_engine.py` to read from SQLite.
4. **Priority 4 (Web Application & Security):** Build `app.py`, `web/routes.py`, `web/api.py`, CSRF protection, security headers, and multi-page dark SOC templates + JS/CSS under `templates/` and `static/`.
5. **Priority 5 (Validation & Docs):** Implement all 10+ automated tests in `tests/`, run `pytest`, record real results in `TESTING_REPORT.md`, and complete `ARCHITECTURE.md` and `README.md`.
