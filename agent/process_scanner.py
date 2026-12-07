"""Contextual process scanner for RootHound IDS 2.0."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime
from typing import Any, Iterable

import psutil

from agent.mitre_mapper import map_behavior_to_mitre
from config import Config

SUSPICIOUS_PATH_FRAGMENTS = (
    "\\appdata\\roaming\\",
    "\\appdata\\local\\temp\\",
    "\\windows\\temp\\",
    "\\temp\\",
    "\\tmp\\",
    "\\downloads\\",
    "\\users\\public\\",
    "\\programdata\\",
    "\\usb\\",
)

OFFENSIVE_TOOL_KEYWORDS = (
    "mimikatz",
    "meterpreter",
    "lazagne",
    "rubeus",
    "sharphound",
    "hacktool",
    "keylogger",
)

ENCODED_PS_FLAGS = (
    "-enc ",
    " -enc",
    "-encodedcommand",
    "frombase64string",
    "invoke-expression",
    "iex(",
    "iex ",
    "-windowstyle hidden",
    "-w hidden",
    "downloadstring",
    "downloadfile",
    "net.webclient",
)

DOWNLOAD_CRADLE_PATTERNS = (
    "curl http",
    "wget http",
    "bitsadmin /transfer",
    "invoke-webrequest",
    "start-bitstransfer",
)

SCRIPT_INTERPRETERS = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "python.exe",
    "pythonw.exe",
}

SUSPICIOUS_PARENT_NAMES = {
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "acrord32.exe",
    "acrobat.exe",
}

_SECRET_ARG_RE = re.compile(
    r"(--?(?:pass(?:word)?|token|secret|api[-_]?key)\s*[= ]\s*)(\S+)",
    re.IGNORECASE,
)


def _redact_cmdline(cmdline: str) -> str:
    """Mask potential credential flags and bound command-line length."""
    sanitized = _SECRET_ARG_RE.sub(r"\1[REDACTED]", cmdline)
    if len(sanitized) > 400:
        return sanitized[:397] + "..."
    return sanitized


def _format_create_time(raw_ct: Any) -> str | None:
    if raw_ct is None:
        return None
    if isinstance(raw_ct, str):
        return raw_ct
    try:
        return datetime.fromtimestamp(float(raw_ct)).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError, OSError):
        return None


def _is_unusual_path(exe_path: str) -> str | None:
    norm = exe_path.replace("/", "\\").lower()
    for frag in SUSPICIOUS_PATH_FRAGMENTS:
        if frag in norm:
            return frag.strip("\\")
    return None


def evaluate_process_context(
    proc: dict[str, Any],
    parent_name: str | None = None,
) -> dict[str, Any]:
    """Evaluate a normalized process dictionary using contextual evidence rules.

    A process name alone (such as cmd.exe, powershell.exe, whoami.exe) NEVER
    triggers a High/Critical or suspicious finding without contextual evidence.
    """
    name = str(proc.get("name") or "unknown").strip()
    name_l = name.lower()
    exe_path = str(proc.get("exe_path") or "").strip()
    cmdline = str(proc.get("cmdline") or "").strip()
    cmd_l = cmdline.lower()
    exe_l = exe_path.replace("/", "\\").lower()
    parent_l = (parent_name or "").strip().lower()

    indicators: list[str] = []
    score = 0

    # 1. Offensive tool keywords in process name, exe path, or command line
    for kw in OFFENSIVE_TOOL_KEYWORDS:
        if kw in name_l or kw in cmd_l or kw in exe_l:
            indicators.append(f"Known offensive tool signature matched: '{kw}'")
            score += 90
            break

    # 2. Encoded / hidden / in-memory PowerShell indicators
    if name_l in {"powershell.exe", "pwsh.exe"}:
        matched_ps = [flag.strip() for flag in ENCODED_PS_FLAGS if flag in cmd_l]
        if matched_ps:
            indicators.append(
                f"Encoded/obfuscated PowerShell indicator(s): {', '.join(matched_ps[:3])}"
            )
            score += 70

    # 3. Living-off-the-land binary (LOLBin) suspicious argument combinations
    if name_l == "certutil.exe" and any(
        tok in cmd_l for tok in ("-urlcache", "-decode", "-split", "http://", "https://")
    ):
        indicators.append("LOLBin certutil.exe invoked with network/decode arguments")
        score += 70
    elif name_l == "mshta.exe" and any(
        tok in cmd_l for tok in ("http://", "https://", "vbscript:", "javascript:")
    ):
        indicators.append("LOLBin mshta.exe invoked with remote or inline script target")
        score += 75
    elif name_l == "regsvr32.exe" and (
        "/i:http" in cmd_l or "scrobj.dll" in cmd_l or ("/s" in cmd_l and "/u" in cmd_l and "/i:" in cmd_l)
    ):
        indicators.append("LOLBin regsvr32.exe invoked with Squiblydoo/remote scriptlet flags")
        score += 75
    elif name_l == "rundll32.exe" and (
        "javascript:" in cmd_l
        or "http://" in cmd_l
        or "https://" in cmd_l
        or _is_unusual_path(cmdline) is not None
    ):
        indicators.append("LOLBin rundll32.exe invoked with script handler or user-writable DLL path")
        score += 65
    elif name_l == "wmic.exe" and ("process call create" in cmd_l or "/node:" in cmd_l):
        indicators.append("LOLBin wmic.exe invoked for process creation or remote execution")
        score += 55

    # 4. Download cradle commands inside shells/interpreters
    if name_l in SCRIPT_INTERPRETERS:
        matched_dl = [pat for pat in DOWNLOAD_CRADLE_PATTERNS if pat in cmd_l]
        if matched_dl:
            indicators.append(
                f"Download cradle indicator in {name}: {', '.join(matched_dl)}"
            )
            score += 55

    # 5. Execution from temporary / user-writable path
    unusual_loc = _is_unusual_path(exe_path)
    if unusual_loc is not None:
        if name_l in SCRIPT_INTERPRETERS or "powershell" in cmd_l or ".vbs" in cmd_l or ".bat" in cmd_l:
            indicators.append(
                f"Script interpreter or script executed from unusual path ({unusual_loc})"
            )
            score += 45
        else:
            indicators.append(
                f"Executable launched from user-writable/temporary path ({unusual_loc})"
            )
            score += 25

    # 6. Script execution targeting temporary/AppData scripts via cmd/wscript/cscript
    if name_l in {"cmd.exe", "wscript.exe", "cscript.exe"} and any(
        frag in cmd_l.replace("/", "\\") for frag in ("\\temp\\", "\\appdata\\roaming\\", "\\users\\public\\")
    ):
        if any(ext in cmd_l for ext in (".bat", ".vbs", ".js", ".ps1", ".hta")):
            indicators.append(
                "Suspicious script command referencing temporary or AppData folder"
            )
            score += 45

    # 7. Suspicious Office/PDF parent spawning shell or script interpreter
    if parent_l in SUSPICIOUS_PARENT_NAMES and name_l in SCRIPT_INTERPRETERS:
        indicators.append(
            f"Suspicious Office/browser parent process ({parent_name}) spawned {name}"
        )
        score += 65

    # Determine severity and confidence strictly from accumulated contextual score
    is_suspicious = len(indicators) > 0
    if score >= 85:
        severity, confidence = "Critical", "High"
    elif score >= 60:
        severity, confidence = "High", "High"
    elif score >= 40:
        severity, confidence = "Medium", "Medium"
    elif score > 0:
        severity, confidence = "Low", "Low"
    else:
        severity, confidence = "Info", "Low"

    mitre = map_behavior_to_mitre(name, indicators, cmdline) if is_suspicious else None

    if is_suspicious:
        explanation = "; ".join(indicators) + "."
    else:
        explanation = "No suspicious behavioral indicators observed."

    enriched = dict(proc)
    enriched.update(
        {
            "cmdline": _redact_cmdline(cmdline) if cmdline else "",
            "is_suspicious": is_suspicious,
            "severity": severity,
            "confidence": confidence,
            "risk_score": min(score, 100),
            "indicators": indicators,
            "mitre_id": mitre["technique_id"] if mitre else None,
            "mitre_name": mitre["technique_name"] if mitre else None,
            "mitre_details": mitre,
            "explanation": explanation,
        }
    )
    return enriched


def collect_running_processes(
    limit: int = Config.PROCESS_SCAN_LIMIT,
    process_records: Iterable[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Collect running OS process metadata via psutil (or injected mock list)."""
    collected: list[dict[str, Any]] = []
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if process_records is not None:
        for item in process_records:
            pid = int(item.get("pid", 0))
            name = str(item.get("name") or "unknown")
            uid_seed = f"{now_str}|{pid}|{name}|{item.get('cmdline', '')}"
            obs_uid = "PROC-" + hashlib.sha256(uid_seed.encode("utf-8")).hexdigest()[:16]
            collected.append(
                {
                    "observation_uid": obs_uid,
                    "timestamp": now_str,
                    "pid": pid,
                    "ppid": item.get("ppid"),
                    "name": name,
                    "exe_path": item.get("exe_path") or item.get("exe") or "",
                    "cmdline": item.get("cmdline") or "",
                    "username": item.get("username"),
                    "create_time": _format_create_time(item.get("create_time")),
                    "parent_name": item.get("parent_name"),
                }
            )
            if len(collected) >= limit:
                break
        return collected

    pid_name_map: dict[int, str] = {}
    attrs = ["pid", "ppid", "name", "exe", "cmdline", "username", "create_time"]
    raw_items: list[dict[str, Any]] = []

    for proc in psutil.process_iter(attrs):
        try:
            info = proc.info
            pid = int(info.get("pid") or 0)
            name = str(info.get("name") or "unknown")
            pid_name_map[pid] = name
            cmdline_list = info.get("cmdline") or []
            if isinstance(cmdline_list, (list, tuple)):
                cmdline_str = " ".join(str(x) for x in cmdline_list)
            else:
                cmdline_str = str(cmdline_list)

            raw_items.append(
                {
                    "pid": pid,
                    "ppid": info.get("ppid"),
                    "name": name,
                    "exe_path": info.get("exe") or "",
                    "cmdline": cmdline_str,
                    "username": info.get("username"),
                    "create_time": _format_create_time(info.get("create_time")),
                }
            )
            if len(raw_items) >= limit:
                break
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    for item in raw_items:
        ppid = item.get("ppid")
        item["parent_name"] = pid_name_map.get(ppid) if ppid is not None else None
        uid_seed = f"{now_str}|{item['pid']}|{item['name']}|{item['cmdline']}"
        item["observation_uid"] = "PROC-" + hashlib.sha256(
            uid_seed.encode("utf-8")
        ).hexdigest()[:16]
        item["timestamp"] = now_str
        collected.append(item)

    return collected


def scan_suspicious_processes(
    process_records: Iterable[dict[str, Any]] | None = None,
    limit: int = Config.PROCESS_SCAN_LIMIT,
) -> dict[str, Any]:
    """Scan processes and return both full inventory and suspicious findings."""
    raw_processes = collect_running_processes(
        limit=limit, process_records=process_records
    )

    evaluated_all: list[dict[str, Any]] = []
    suspicious: list[dict[str, Any]] = []
    mitre_matches: list[dict[str, Any]] = []

    for proc in raw_processes:
        result = evaluate_process_context(proc, parent_name=proc.get("parent_name"))
        evaluated_all.append(result)
        if result["is_suspicious"]:
            suspicious.append(result)
            if result.get("mitre_details"):
                mitre_matches.append(
                    {
                        "process": result["name"],
                        "pid": result["pid"],
                        "command": result["cmdline"],
                        "severity": result["severity"],
                        "confidence": result["confidence"],
                        "indicators": result["indicators"],
                        **result["mitre_details"],
                    }
                )

    return {
        "scan_id": "SCAN-" + datetime.now().strftime("%Y%m%d%H%M%S%f"),
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "total_scanned": len(evaluated_all),
        "all_processes": evaluated_all,
        "suspicious_processes": suspicious,
        "mitre_matches": mitre_matches,
    }
