"""Evidence-based MITRE ATT&CK mapping for RootHound IDS 2.0.

Mappings are strictly conditioned on observed behavioral indicators and never
assigned solely because a legitimate Windows binary name is running.
Reference: https://attack.mitre.org/
"""

from __future__ import annotations

from typing import Any

MITRE_TECHNIQUES: dict[str, dict[str, str]] = {
    "T1110.001": {
        "id": "T1110.001",
        "name": "Brute Force: Password Guessing",
        "tactic": "Credential Access",
        "description": (
            "Adversaries may use password guessing to obtain access to accounts "
            "without prior knowledge of credentials, generating repeated failed logons."
        ),
        "url": "https://attack.mitre.org/techniques/T1110/001/",
    },
    "T1059.001": {
        "id": "T1059.001",
        "name": "Command and Scripting Interpreter: PowerShell",
        "tactic": "Execution",
        "description": (
            "Abuse of PowerShell commands and scripts (e.g., encoded payloads, "
            "hidden windows, or download cradles) for execution."
        ),
        "url": "https://attack.mitre.org/techniques/T1059/001/",
    },
    "T1059.003": {
        "id": "T1059.003",
        "name": "Command and Scripting Interpreter: Windows Command Shell",
        "tactic": "Execution",
        "description": (
            "Abuse of cmd.exe to execute suspicious scripts, spawn child payloads "
            "from Office/browser parents, or run binaries from temporary folders."
        ),
        "url": "https://attack.mitre.org/techniques/T1059/003/",
    },
    "T1059.005": {
        "id": "T1059.005",
        "name": "Command and Scripting Interpreter: Visual Basic",
        "tactic": "Execution",
        "description": (
            "Execution of malicious or suspicious VBScript payloads via wscript.exe "
            "or cscript.exe from user-writable locations."
        ),
        "url": "https://attack.mitre.org/techniques/T1059/005/",
    },
    "T1047": {
        "id": "T1047",
        "name": "Windows Management Instrumentation",
        "tactic": "Execution",
        "description": (
            "Abuse of WMI (e.g., wmic process call create or remote /node execution) "
            "to execute commands locally or remotely."
        ),
        "url": "https://attack.mitre.org/techniques/T1047/",
    },
    "T1105": {
        "id": "T1105",
        "name": "Ingress Tool Transfer",
        "tactic": "Command and Control",
        "description": (
            "Transferring tools or payloads from an external system using utilities "
            "such as certutil, bitsadmin, curl, wget, or PowerShell web clients."
        ),
        "url": "https://attack.mitre.org/techniques/T1105/",
    },
    "T1140": {
        "id": "T1140",
        "name": "Deobfuscate/Decode Files or Information",
        "tactic": "Defense Evasion",
        "description": (
            "Using native tools such as certutil -decode or Base64 decoding to "
            "reconstruct obfuscated payloads on disk or in memory."
        ),
        "url": "https://attack.mitre.org/techniques/T1140/",
    },
    "T1218.005": {
        "id": "T1218.005",
        "name": "System Binary Proxy Execution: Mshta",
        "tactic": "Defense Evasion",
        "description": (
            "Abuse of mshta.exe to proxy execution of malicious HTA files or inline "
            "VBScript/JavaScript from remote or local sources."
        ),
        "url": "https://attack.mitre.org/techniques/T1218/005/",
    },
    "T1218.010": {
        "id": "T1218.010",
        "name": "System Binary Proxy Execution: Regsvr32",
        "tactic": "Defense Evasion",
        "description": (
            "Abuse of regsvr32.exe (Squiblydoo) with /i:http or scrobj.dll to "
            "bypass application control mechanisms."
        ),
        "url": "https://attack.mitre.org/techniques/T1218/010/",
    },
    "T1218.011": {
        "id": "T1218.011",
        "name": "System Binary Proxy Execution: Rundll32",
        "tactic": "Defense Evasion",
        "description": (
            "Abuse of rundll32.exe to execute script protocol handlers or DLLs "
            "located in suspicious user-writable paths."
        ),
        "url": "https://attack.mitre.org/techniques/T1218/011/",
    },
    "T1003": {
        "id": "T1003",
        "name": "OS Credential Dumping",
        "tactic": "Credential Access",
        "description": (
            "Indicators associated with credential-harvesting tools targeting LSASS "
            "memory, SAM, or cached secrets."
        ),
        "url": "https://attack.mitre.org/techniques/T1003/",
    },
    "T1056.001": {
        "id": "T1056.001",
        "name": "Input Capture: Keylogging",
        "tactic": "Collection",
        "description": (
            "Indicators associated with software designed to intercept user keystrokes."
        ),
        "url": "https://attack.mitre.org/techniques/T1056/001/",
    },
    "T1036": {
        "id": "T1036",
        "name": "Masquerading / Execution from Unusual Location",
        "tactic": "Defense Evasion",
        "description": (
            "Suspicious script or binary execution from temporary or user-writable "
            "directories alongside anomalous behavioral indicators."
        ),
        "url": "https://attack.mitre.org/techniques/T1036/",
    },
}


def get_technique_details(technique_id: str) -> dict[str, str] | None:
    """Return official metadata for a MITRE ATT&CK technique ID."""
    return MITRE_TECHNIQUES.get(technique_id)


def map_behavior_to_mitre(
    process_name: str,
    indicators: list[str],
    cmdline: str = "",
) -> dict[str, Any] | None:
    """Map observed process behavior to a MITRE ATT&CK technique.

    Returns None when no supporting behavioral indicators exist, ensuring
    legitimate utilities (cmd.exe, powershell.exe, whoami.exe) are never
    flagged solely by name.
    """
    if not indicators:
        return None

    name_l = (process_name or "").strip().lower()
    cmd_l = (cmdline or "").lower()
    ind_l = " ".join(indicators).lower()

    technique_id: str | None = None

    if "keylogger" in ind_l or "keylogger" in name_l:
        technique_id = "T1056.001"
    elif any(
        tok in ind_l or tok in cmd_l
        for tok in ("mimikatz", "lazagne", "rubeus", "credential", "lsass")
    ):
        technique_id = "T1003"
    elif name_l in {"powershell.exe", "pwsh.exe"} and any(
        k in ind_l for k in ("encoded", "obfuscated", "hidden", "download", "office/browser")
    ):
        technique_id = "T1059.001"
    elif name_l == "certutil.exe":
        if "decode" in cmd_l:
            technique_id = "T1140"
        elif any(k in cmd_l for k in ("urlcache", "http://", "https://", "split")):
            technique_id = "T1105"
    elif name_l == "mshta.exe" and ("lolbin" in ind_l or "temp" in ind_l or "http" in cmd_l):
        technique_id = "T1218.005"
    elif name_l == "regsvr32.exe" and "lolbin" in ind_l:
        technique_id = "T1218.010"
    elif name_l == "rundll32.exe" and ("lolbin" in ind_l or "temp" in ind_l):
        technique_id = "T1218.011"
    elif name_l == "wmic.exe" and "lolbin" in ind_l:
        technique_id = "T1047"
    elif any(k in ind_l for k in ("download cradle", "ingress", "bitsadmin")):
        technique_id = "T1105"
    elif name_l in {"wscript.exe", "cscript.exe"} and (
        "temp" in ind_l or "unusual path" in ind_l or "office/browser" in ind_l
    ):
        technique_id = "T1059.005"
    elif name_l == "cmd.exe" and (
        "office/browser" in ind_l or "download" in ind_l or "script" in ind_l or "suspicious command" in ind_l
    ):
        technique_id = "T1059.003"
    elif "offensive tool" in ind_l:
        technique_id = "T1059.001" if "powershell" in name_l else "T1036"
    elif "unusual path" in ind_l and len(indicators) >= 2:
        technique_id = "T1036"

    if not technique_id:
        return None

    meta = MITRE_TECHNIQUES[technique_id]
    return {
        "technique_id": meta["id"],
        "technique_name": meta["name"],
        "tactic": meta["tactic"],
        "description": meta["description"],
        "url": meta["url"],
        "evidence_status": "Potential Technique Match (Evidence-Based)",
    }
