# RootHound IDS 2.0 — Automated Testing & Validation Report

**Test Date:** 2026-12-07  
**Environment:** Windows (`win32`), Python `3.12.1`, `pytest 9.1.1`, `Flask 2.3.0`, `psutil 5.9.8`, `pywin32 306`  
**Command Executed:** `python -m pytest -v` (from `roothound/`)

---

## 1. Summary of Executed Test Suite

- **Total Tests Collected:** 16  
- **Passed:** 16  
- **Failed:** 0  
- **Execution Time:** 1.53 seconds  

*(Note: Flask/Werkzeug 2.3.0 emits Python 3.12 `ast.Str` deprecation warnings from `werkzeug/routing/rules.py`; no RootHound application errors occurred.)*

---

## 2. Detailed Test Matrix (Mapped to Assignment Requirements)

| Assignment Test | Pytest Case | Expected Outcome | Observed Result |
| :--- | :--- | :--- | :--- |
| **TEST 1:** Normal login activity | `tests/test_log_detection.py::test_01_normal_login_activity_no_alert` | Event `4624` ignored by 4625 parser; single Event `4625` produces no brute-force alert | **PASSED** |
| **TEST 2:** Three failed login attempts | `tests/test_log_detection.py::test_02_three_failed_attempts_below_threshold_no_alert` | No alert when threshold is `5` | **PASSED** |
| **TEST 3:** Five failed login attempts within 5 min | `tests/test_log_detection.py::test_03_five_failed_attempts_within_five_minutes_triggers_alert` | Brute-force alert generated with IP, count (`5`), `T1110.001`, non-compromise caveat | **PASSED** |
| **TEST 4:** Failed attempts spread over several days | `tests/test_log_detection.py::test_04_spread_out_failed_attempts_outside_window_no_alert` | No alert when attempts fall outside the 5-minute window | **PASSED** |
| **TEST 5:** Missing source IP | `tests/test_log_detection.py::test_05_missing_source_ip_handled_gracefully` | Missing IP stored as `None`, FQDN/invalid IP rejected by `validate_ip()`, no crash | **PASSED** |
| **Event Log Handle & Access Denied** | `tests/test_log_detection.py::test_collect_logs_closes_handle_and_handles_access_denied` | `CloseEventLog` always called; WinError `1314` returns structured `access_denied` | **PASSED** |
| **TEST 6:** Normal Windows utility execution | `tests/test_process_detection.py::test_06_normal_windows_utilities_do_not_trigger_high_alerts` | `cmd.exe`, `powershell.exe`, `whoami.exe` in `System32` produce `0` alerts & `0` MITRE matches | **PASSED** |
| **TEST 7:** Suspicious command-line indicators | `tests/test_process_detection.py::test_07_suspicious_command_line_indicators_trigger_contextual_alerts` | Encoded PowerShell (`winword.exe` parent) & `certutil -urlcache` trigger `High` alerts | **PASSED** |
| **TEST 8:** Evidence-based MITRE mapping | `tests/test_process_detection.py::test_08_mitre_mapping_requires_behavioral_evidence` | Returns `None` without indicators; maps `T1059.001` / `T1218.005` with evidence | **PASSED** |
| **Double-Scan Fix Verification** | `tests/test_process_detection.py::test_analyze_processes_calls_scanner_once` | `analyze_processes()` calls `scan_suspicious_processes()` exactly once | **PASSED** |
| **Null Path & CLI Redaction Safety** | `tests/test_process_detection.py::test_none_exe_path_and_secret_redaction_safe` | `exe_path=None` safe; `--password=...` redacted; `live_process_monitor` runs cleanly | **PASSED** |
| **Low-Noise Path Filtering** | `tests/test_process_detection.py::test_low_severity_path_only_observation_does_not_spam_alerts` | Path-only non-interpreter binary marked `Low` in process view, does not spam `alerts` | **PASSED** |
| **Risk Scoring & Normalization** | `tests/test_risk_engine.py::test_risk_score_and_severity_tiers` | Deterministic 0–100 scoring maps to `Low`, `Medium`, `High`, `Critical` | **PASSED** |
| **Alert Deduplication** | `tests/test_risk_engine.py::test_normalize_and_deduplicate_alerts` | Duplicate `alert_uid` entries collapsed; invalid severity/status coerced safely | **PASSED** |
| **TEST 9:** Dashboard routes, APIs & CSRF | `tests/test_api.py::test_09_dashboard_pages_and_api_endpoints` | All 5 HTML routes return `200`; CSRF rejects `403` without token; `/api/simulate` & triage update SQLite | **PASSED** |
| **TEST 10:** SQLite persistence across restart | `tests/test_api.py::test_10_database_persistence_across_app_restart` | Recreated Flask app reads persisted events & `Resolved` alert from SQLite | **PASSED** |

---

## 3. Live Host Smoke Test (Non-Elevated Windows Session)

Executed via Flask `test_client()` against a temporary SQLite database calling `POST /api/scan` and `GET /api/processes`:

- **HTTP Status:** `200 OK` (no HTTP 500 crash)
- **Windows Security Log Status:** `access_denied` (`WinError 1314`) — handled gracefully with actionable instructions
- **Live Processes Scanned via `psutil`:** `315` processes enumerated and stored
- **Compatibility Entry Point (`web/app.py`):** Verified importable (`COMPAT_SHIM_OK: True`)

---

## 4. Raw `pytest -v` Output

```text
============================= test session starts =============================
platform win32 -- Python 3.12.1, pytest-9.1.1, pluggy-1.6.0 -- C:\Users\PRIYANJAL GOYAL\AppData\Local\Programs\Python\Python312\python.exe
cachedir: .pytest_cache
rootdir: c:\Users\PRIYANJAL GOYAL\Downloads\RootHound_Full_Updated\roothound
plugins: anyio-4.2.0, Faker-40.39.0
collecting ... collected 16 items

tests/test_api.py::test_09_dashboard_pages_and_api_endpoints PASSED      [  6%]
tests/test_api.py::test_10_database_persistence_across_app_restart PASSED [ 12%]
tests/test_log_detection.py::test_01_normal_login_activity_no_alert PASSED [ 18%]
tests/test_log_detection.py::test_02_three_failed_attempts_below_threshold_no_alert PASSED [ 25%]
tests/test_log_detection.py::test_03_five_failed_attempts_within_five_minutes_triggers_alert PASSED [ 31%]
tests/test_log_detection.py::test_04_spread_out_failed_attempts_outside_window_no_alert PASSED [ 37%]
tests/test_log_detection.py::test_05_missing_source_ip_handled_gracefully PASSED [ 43%]
tests/test_log_detection.py::test_collect_logs_closes_handle_and_handles_access_denied PASSED [ 50%]
tests/test_process_detection.py::test_06_normal_windows_utilities_do_not_trigger_high_alerts PASSED [ 56%]
tests/test_process_detection.py::test_07_suspicious_command_line_indicators_trigger_contextual_alerts PASSED [ 62%]
tests/test_process_detection.py::test_08_mitre_mapping_requires_behavioral_evidence PASSED [ 68%]
tests/test_process_detection.py::test_analyze_processes_calls_scanner_once PASSED [ 75%]
tests/test_process_detection.py::test_none_exe_path_and_secret_redaction_safe PASSED [ 81%]
tests/test_process_detection.py::test_low_severity_path_only_observation_does_not_spam_alerts PASSED [ 87%]
tests/test_risk_engine.py::test_risk_score_and_severity_tiers PASSED     [ 93%]
tests/test_risk_engine.py::test_normalize_and_deduplicate_alerts PASSED  [100%]

====================== 16 passed, 2383 warnings in 1.53s ======================
```
