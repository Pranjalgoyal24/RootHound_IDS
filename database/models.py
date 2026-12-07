"""SQLite schema definitions and default seed data for RootHound IDS 2.0."""

from __future__ import annotations

import json

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_uid TEXT UNIQUE NOT NULL,
    event_id INTEGER NOT NULL,
    timestamp TEXT NOT NULL,
    username TEXT,
    source_ip TEXT,
    logon_type TEXT,
    workstation TEXT,
    failure_reason TEXT,
    raw_summary TEXT,
    source_mode TEXT NOT NULL DEFAULT 'windows_security_log',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_security_events_timestamp
    ON security_events (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_ip
    ON security_events (source_ip);
CREATE INDEX IF NOT EXISTS idx_security_events_event_id
    ON security_events (event_id);

CREATE TABLE IF NOT EXISTS process_observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    observation_uid TEXT UNIQUE NOT NULL,
    scan_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    pid INTEGER NOT NULL,
    ppid INTEGER,
    name TEXT NOT NULL,
    exe_path TEXT,
    cmdline TEXT,
    username TEXT,
    create_time TEXT,
    is_suspicious INTEGER NOT NULL DEFAULT 0,
    severity TEXT NOT NULL DEFAULT 'Info',
    confidence TEXT NOT NULL DEFAULT 'Low',
    indicators_json TEXT,
    mitre_id TEXT,
    mitre_name TEXT,
    explanation TEXT
);

CREATE INDEX IF NOT EXISTS idx_proc_obs_scan_id
    ON process_observations (scan_id);
CREATE INDEX IF NOT EXISTS idx_proc_obs_suspicious
    ON process_observations (is_suspicious, timestamp DESC);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_uid TEXT UNIQUE NOT NULL,
    timestamp TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    risk_score INTEGER NOT NULL DEFAULT 0,
    source_info TEXT,
    evidence TEXT,
    mitre_id TEXT,
    mitre_name TEXT,
    rule_name TEXT,
    recommendation TEXT,
    status TEXT NOT NULL DEFAULT 'New',
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_status
    ON alerts (status);
CREATE INDEX IF NOT EXISTS idx_alerts_severity
    ON alerts (severity);
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp
    ON alerts (timestamp DESC);

CREATE TABLE IF NOT EXISTS detection_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_key TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    params_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""

DEFAULT_DETECTION_RULES = [
    (
        "brute_force_4625",
        "Failed Logon Brute-Force Threshold",
        "Brute Force",
        "Flags repeated Windows Event ID 4625 failed logons from the same source within a configurable time window.",
        "High",
        1,
        json.dumps({"threshold": 5, "window_minutes": 5}),
    ),
    (
        "encoded_powershell",
        "Encoded or Obfuscated PowerShell Execution",
        "Suspicious Process",
        "Detects PowerShell processes invoked with encoded commands, hidden windows, or in-memory download cradles.",
        "High",
        1,
        json.dumps({"indicators": ["-enc", "-encodedcommand", "frombase64string", "invoke-expression"]}),
    ),
    (
        "temp_directory_execution",
        "Execution from User-Writable / Temporary Path",
        "Suspicious Process",
        "Flags executables or script interpreters running from Temp, AppData\\Roaming, Downloads, or Public folders.",
        "Medium",
        1,
        json.dumps({"paths": ["\\temp\\", "\\appdata\\roaming\\", "\\downloads\\", "\\users\\public\\"]}),
    ),
    (
        "lolbin_proxy_abuse",
        "Living-off-the-Land Binary Suspicious Arguments",
        "Suspicious Process",
        "Detects native Windows binaries (certutil, mshta, rundll32, regsvr32) invoked with download or script-proxy flags.",
        "High",
        1,
        json.dumps({"binaries": ["certutil.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe"]}),
    ),
    (
        "offensive_tool_signature",
        "Known Credential / Post-Exploitation Tool Name",
        "Suspicious Process",
        "Flags running processes whose executable or command line references known offensive tool signatures.",
        "Critical",
        1,
        json.dumps({"keywords": ["mimikatz", "meterpreter", "lazagne", "rubeus", "sharphound"]}),
    ),
]

VALID_ALERT_STATUSES = ("New", "Acknowledged", "Resolved")
VALID_SEVERITIES = ("Low", "Medium", "High", "Critical")
