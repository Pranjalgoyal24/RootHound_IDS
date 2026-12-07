"""Windows Security Event Log collector for RootHound IDS 2.0."""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import platform
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from config import Config

logger = logging.getLogger("roothound.collect_logs")

try:
    import win32api  # type: ignore
    import win32evtlog  # type: ignore
    import win32security  # type: ignore
    import pywintypes  # type: ignore

    HAS_WIN32 = True
except ImportError:  # pragma: no cover - non-Windows environments
    win32api = None
    win32evtlog = None
    win32security = None
    pywintypes = None
    HAS_WIN32 = False


LOGON_TYPE_MAP = {
    "2": "2 (Interactive)",
    "3": "3 (Network)",
    "4": "4 (Batch)",
    "5": "5 (Service)",
    "7": "7 (Unlock)",
    "8": "8 (NetworkCleartext)",
    "9": "9 (NewCredentials)",
    "10": "10 (RemoteInteractive/RDP)",
    "11": "11 (CachedInteractive)",
}

FAILURE_STATUS_MAP = {
    "0xc0000064": "Account does not exist (0xc0000064)",
    "0xc000006a": "Incorrect password (0xc000006a)",
    "0xc000006d": "Bad username or password (0xc000006d)",
    "0xc000006e": "Account logon restriction (0xc000006e)",
    "0xc000006f": "Logon outside permitted hours (0xc000006f)",
    "0xc0000070": "Workstation restriction violation (0xc0000070)",
    "0xc0000071": "Expired password (0xc0000071)",
    "0xc0000072": "Account currently disabled (0xc0000072)",
    "0xc0000234": "Account locked out (0xc0000234)",
    "%%2304": "An error occurred during logon (%%2304)",
    "%%2313": "Unknown user name or bad password (%%2313)",
}


def _clean_field(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text in {"-", "N/A", "(null)", "NULL"}:
        return None
    return text


def validate_ip(candidate: Any) -> str | None:
    """Return canonical IP string if valid IPv4/IPv6, else None."""
    cleaned = _clean_field(candidate)
    if not cleaned:
        return None
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        return str(ip_obj)
    except ValueError:
        return None


def _coerce_timestamp(raw_time: Any) -> datetime:
    if isinstance(raw_time, datetime):
        return raw_time.replace(tzinfo=None)
    if isinstance(raw_time, str):
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
            try:
                return datetime.strptime(raw_time[:19], fmt)
            except ValueError:
                continue
    # pywintypes.datetime is a datetime subclass on Windows, handled above;
    # fallback to current time only if object exposes Format()
    if hasattr(raw_time, "Format"):
        try:
            return datetime.strptime(raw_time.Format("%Y-%m-%d %H:%M:%S"), "%Y-%m-%d %H:%M:%S")
        except Exception:
            pass
    return datetime.now().replace(microsecond=0)


def _compute_event_uid(
    event_id: int,
    timestamp_str: str,
    username: str | None,
    source_ip: str | None,
    workstation: str | None,
    record_number: Any = None,
) -> str:
    payload = "|".join(
        [
            str(event_id),
            timestamp_str,
            username or "",
            source_ip or "",
            workstation or "",
            str(record_number or ""),
        ]
    )
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:20]
    return f"EV-{event_id}-{digest}"


def parse_event_record(
    record: Any,
    source_mode: str = "windows_security_log",
) -> dict[str, Any] | None:
    """Parse a Windows Event Log record (or mock record) into structured fields.

    Returns None if the event is not a monitored Event ID (currently 4625).
    """
    raw_event_id = getattr(record, "EventID", 0)
    # Windows EventID may include qualifier bits in upper 16 bits
    event_id = int(raw_event_id) & 0xFFFF
    if event_id != 4625:
        return None

    inserts = list(getattr(record, "StringInserts", None) or [])
    ts = _coerce_timestamp(getattr(record, "TimeGenerated", None))
    timestamp_str = ts.strftime("%Y-%m-%d %H:%M:%S")

    def _idx(i: int) -> str | None:
        return _clean_field(inserts[i]) if 0 <= i < len(inserts) else None

    username = _idx(5)
    raw_status = (_idx(7) or "").lower()
    raw_reason = (_idx(8) or "").lower()
    raw_substatus = (_idx(9) or "").lower()

    failure_reason = (
        FAILURE_STATUS_MAP.get(raw_substatus)
        or FAILURE_STATUS_MAP.get(raw_status)
        or FAILURE_STATUS_MAP.get(raw_reason)
        or _idx(8)
        or _idx(7)
    )

    raw_logon_type = _idx(10)
    logon_type = (
        LOGON_TYPE_MAP.get(raw_logon_type, raw_logon_type)
        if raw_logon_type
        else None
    )
    workstation = _idx(13)

    # Event 4625 standard IP address slot is index 19; fallback scans inserts safely
    source_ip = validate_ip(_idx(19))
    if source_ip is None:
        for item in inserts:
            valid = validate_ip(item)
            if valid is not None:
                source_ip = valid
                break

    record_number = getattr(record, "RecordNumber", None)
    event_uid = _compute_event_uid(
        event_id=event_id,
        timestamp_str=timestamp_str,
        username=username,
        source_ip=source_ip,
        workstation=workstation,
        record_number=record_number,
    )

    user_label = username or "Unavailable"
    ip_label = source_ip or "Unavailable"
    reason_label = failure_reason or "Reason not recorded"
    raw_summary = (
        f"Failed logon (4625) for account '{user_label}' from IP {ip_label} "
        f"[{reason_label}]"
    )

    return {
        "event_uid": event_uid,
        "event_id": event_id,
        "timestamp": timestamp_str,
        "username": username,
        "source_ip": source_ip,
        "logon_type": logon_type,
        "workstation": workstation,
        "failure_reason": failure_reason,
        "raw_summary": raw_summary,
        "source_mode": source_mode,
    }


def _enable_security_privilege() -> bool:
    """Enable SeSecurityPrivilege in the current process token if held (e.g. Admin)."""
    if win32api is None or win32security is None:
        return False
    token = None
    try:
        token = win32security.OpenProcessToken(
            win32api.GetCurrentProcess(),
            win32security.TOKEN_ADJUST_PRIVILEGES | win32security.TOKEN_QUERY,
        )
        luid = win32security.LookupPrivilegeValue(
            None, win32security.SE_SECURITY_NAME
        )
        win32security.AdjustTokenPrivileges(
            token, False, [(luid, win32security.SE_PRIVILEGE_ENABLED)]
        )
        # WinError 0 means all requested privileges were adjusted; 1300 means not held
        return win32api.GetLastError() == 0
    except Exception:
        return False
    finally:
        if token is not None and win32api is not None:
            try:
                win32api.CloseHandle(token)
            except Exception:
                pass


def parse_event_xml(
    xml_str: str,
    source_mode: str = "windows_security_log",
) -> dict[str, Any] | None:
    """Parse an Event ID 4625 XML string rendered by EvtRenderEventXml."""
    try:
        root = ET.fromstring(xml_str)
    except ET.ParseError:
        return None

    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag.split("}", 1)[0] + "}"

    event_id_el = root.find(f".//{ns}System/{ns}EventID")
    if event_id_el is None or not event_id_el.text:
        return None
    try:
        event_id = int(event_id_el.text.strip()) & 0xFFFF
    except ValueError:
        return None
    if event_id != 4625:
        return None

    time_el = root.find(f".//{ns}System/{ns}TimeCreated")
    sys_time_raw = time_el.attrib.get("SystemTime", "") if time_el is not None else ""
    if sys_time_raw:
        try:
            iso_clean = sys_time_raw.replace("Z", "+00:00")
            # Trim sub-microsecond 7-digit Windows ticks if present
            if "." in iso_clean:
                head, tail = iso_clean.split(".", 1)
                if "+" in tail:
                    frac, tz = tail.split("+", 1)
                    iso_clean = f"{head}.{frac[:6]}+{tz}"
                elif "-" in tail:
                    frac, tz = tail.split("-", 1)
                    iso_clean = f"{head}.{frac[:6]}-{tz}"
                else:
                    iso_clean = f"{head}.{tail[:6]}"
            dt_obj = datetime.fromisoformat(iso_clean)
            if dt_obj.tzinfo is not None:
                dt_obj = dt_obj.astimezone().replace(tzinfo=None)
        except ValueError:
            dt_obj = datetime.now().replace(microsecond=0)
    else:
        dt_obj = datetime.now().replace(microsecond=0)

    timestamp_str = dt_obj.strftime("%Y-%m-%d %H:%M:%S")

    rec_el = root.find(f".//{ns}System/{ns}EventRecordID")
    record_number = rec_el.text.strip() if rec_el is not None and rec_el.text else None

    data_map: dict[str, str] = {}
    for data_el in root.findall(f".//{ns}EventData/{ns}Data"):
        key = data_el.attrib.get("Name")
        if key:
            data_map[key] = data_el.text or ""

    username = _clean_field(data_map.get("TargetUserName"))
    raw_status = (_clean_field(data_map.get("Status")) or "").lower()
    raw_reason = (_clean_field(data_map.get("FailureReason")) or "").lower()
    raw_substatus = (_clean_field(data_map.get("SubStatus")) or "").lower()

    failure_reason = (
        FAILURE_STATUS_MAP.get(raw_substatus)
        or FAILURE_STATUS_MAP.get(raw_status)
        or FAILURE_STATUS_MAP.get(raw_reason)
        or _clean_field(data_map.get("FailureReason"))
        or _clean_field(data_map.get("Status"))
    )

    raw_logon_type = _clean_field(data_map.get("LogonType"))
    logon_type = (
        LOGON_TYPE_MAP.get(raw_logon_type, raw_logon_type)
        if raw_logon_type
        else None
    )
    workstation = _clean_field(data_map.get("WorkstationName"))
    source_ip = validate_ip(data_map.get("IpAddress"))

    event_uid = _compute_event_uid(
        event_id=event_id,
        timestamp_str=timestamp_str,
        username=username,
        source_ip=source_ip,
        workstation=workstation,
        record_number=record_number,
    )

    user_label = username or "Unavailable"
    ip_label = source_ip or "Unavailable"
    reason_label = failure_reason or "Reason not recorded"
    raw_summary = (
        f"Failed logon (4625) for account '{user_label}' from IP {ip_label} "
        f"[{reason_label}]"
    )

    return {
        "event_uid": event_uid,
        "event_id": event_id,
        "timestamp": timestamp_str,
        "username": username,
        "source_ip": source_ip,
        "logon_type": logon_type,
        "workstation": workstation,
        "failure_reason": failure_reason,
        "raw_summary": raw_summary,
        "source_mode": source_mode,
    }


def _collect_via_evtquery(
    log_type: str,
    max_events: int,
    cutoff: datetime,
) -> list[dict[str, Any]]:
    """Query Event ID 4625 via Windows EvtQuery (wevtapi.dll)."""
    flags = (
        win32evtlog.EvtQueryChannelPath
        | win32evtlog.EvtQueryReverseDirection
    )
    query_handle = win32evtlog.EvtQuery(
        log_type, flags, "*[System[(EventID=4625)]]"
    )
    parsed_events: list[dict[str, Any]] = []
    batch_size = min(max_events, 50)
    while len(parsed_events) < max_events:
        handles = win32evtlog.EvtNext(query_handle, batch_size)
        if not handles:
            break
        stop = False
        for ev_handle in handles:
            xml_str = win32evtlog.EvtRender(
                ev_handle, win32evtlog.EvtRenderEventXml
            )
            parsed = parse_event_xml(xml_str)
            if not parsed:
                continue
            rec_dt = datetime.strptime(parsed["timestamp"], "%Y-%m-%d %H:%M:%S")
            if rec_dt < cutoff:
                stop = True
                break
            parsed_events.append(parsed)
            if len(parsed_events) >= max_events:
                stop = True
                break
        if stop:
            break
    return parsed_events


def collect_logs(
    limit: int | None = None,
    lookback_hours: int | None = None,
    server: str = Config.EVENT_LOG_SERVER,
    log_type: str = Config.EVENT_LOG_TYPE,
    reader_fn: Callable[[], list[Any]] | None = None,
) -> dict[str, Any]:
    """Collect and structure Event ID 4625 records from Windows Security Event Log.

    Never crashes on permission errors or unsupported OSes; instead returns a
    structured result dictionary with `status`, `message`, and `events`.
    """
    max_events = Config.EVENT_LOG_LIMIT if limit is None else max(1, int(limit))
    hours = (
        Config.EVENT_LOG_LOOKBACK_HOURS
        if lookback_hours is None
        else max(1, int(lookback_hours))
    )
    cutoff = datetime.now() - timedelta(hours=hours)

    if reader_fn is not None:
        parsed_events: list[dict[str, Any]] = []
        for rec in reader_fn():
            parsed = parse_event_record(rec)
            if not parsed:
                continue
            rec_dt = datetime.strptime(parsed["timestamp"], "%Y-%m-%d %H:%M:%S")
            if rec_dt < cutoff:
                continue
            parsed_events.append(parsed)
            if len(parsed_events) >= max_events:
                break
        return {
            "status": "ok",
            "message": f"Collected {len(parsed_events)} Event 4625 record(s).",
            "events": parsed_events,
            "error_code": None,
        }

    if platform.system() != "Windows" or not HAS_WIN32:
        return {
            "status": "unsupported_os",
            "message": (
                "Windows Event Log collection requires Windows and pywin32. "
                f"Detected OS: {platform.system()}. Use the simulation loader to test detection."
            ),
            "events": [],
            "error_code": None,
        }

    handle = None
    parsed_events = []
    _enable_security_privilege()
    try:
        query_flags = (
            win32evtlog.EVENTLOG_BACKWARDS_READ
            | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        )
        handle = win32evtlog.OpenEventLog(server, log_type)
        stop_reading = False

        while not stop_reading:
            records = win32evtlog.ReadEventLog(handle, query_flags, 0)
            if not records:
                break
            for rec in records:
                rec_dt = _coerce_timestamp(getattr(rec, "TimeGenerated", None))
                if rec_dt < cutoff:
                    stop_reading = True
                    break

                parsed = parse_event_record(rec)
                if parsed:
                    parsed_events.append(parsed)
                    if len(parsed_events) >= max_events:
                        stop_reading = True
                        break

        return {
            "status": "ok",
            "message": f"Collected {len(parsed_events)} Event 4625 record(s) from Windows Security Log.",
            "events": parsed_events,
            "error_code": None,
        }
    except Exception as exc:
        err_code = None
        if pywintypes is not None and isinstance(exc, pywintypes.error):
            err_code = exc.winerror
        if err_code in (5, 1314) and hasattr(win32evtlog, "EvtQuery"):
            try:
                evt_events = _collect_via_evtquery(log_type, max_events, cutoff)
                return {
                    "status": "ok",
                    "message": (
                        f"Collected {len(evt_events)} Event 4625 record(s) from "
                        "Windows Security Log (EvtQuery)."
                    ),
                    "events": evt_events,
                    "error_code": None,
                }
            except Exception as evt_exc:
                if pywintypes is not None and isinstance(evt_exc, pywintypes.error):
                    err_code = evt_exc.winerror
        if err_code in (5, 1314):
            msg = (
                "Access denied reading Windows Security Event Log (WinError "
                f"{err_code}). Stop any previous non-admin python app.py process, "
                "run PowerShell as Administrator, or use Safe Simulation Mode."
            )
            logger.warning(msg)
            return {
                "status": "access_denied",
                "message": msg,
                "events": [],
                "error_code": err_code,
            }

        msg = f"Failed to read Windows Event Log: {exc}"
        logger.error(msg)
        return {
            "status": "error",
            "message": msg,
            "events": [],
            "error_code": err_code,
        }
    finally:
        if handle is not None and win32evtlog is not None:
            try:
                win32evtlog.CloseEventLog(handle)
            except Exception as close_exc:
                logger.debug("Error closing event log handle: %s", close_exc)


def generate_sample_security_events(
    base_time: datetime | None = None,
) -> list[dict[str, Any]]:
    """Generate safe, deterministic simulated Event 4625 records for testing/demo.

    Produces:
    - 6 rapid failed attempts from 198.51.100.42 within 3 minutes (triggers brute force)
    - 2 isolated failed attempts from 203.0.113.15 (normal typos, below threshold)
    """
    now = (base_time or datetime.now()).replace(microsecond=0)
    samples: list[dict[str, Any]] = []

    class _MockRecord:
        def __init__(
            self,
            record_number: int,
            ts: datetime,
            user: str,
            ip: str | None,
            logon_type: str,
            workstation: str,
            substatus: str,
        ) -> None:
            self.EventID = 4625
            self.RecordNumber = record_number
            self.TimeGenerated = ts
            inserts = ["-"] * 21
            inserts[5] = user
            inserts[7] = "0xc000006d"
            inserts[8] = "%%2313"
            inserts[9] = substatus
            inserts[10] = logon_type
            inserts[13] = workstation
            inserts[19] = ip or "-"
            self.StringInserts = inserts

    # Scenario A: 6 failed RDP logons within 3 minutes from TEST-NET-2 IP
    for i in range(6):
        rec = _MockRecord(
            record_number=9001 + i,
            ts=now - timedelta(seconds=180 - i * 30),
            user="admin_test",
            ip="198.51.100.42",
            logon_type="10",
            workstation="EXT-HOST-01",
            substatus="0xc000006a",
        )
        parsed = parse_event_record(rec, source_mode="simulation")
        if parsed:
            samples.append(parsed)

    # Scenario B: 2 isolated user typos from TEST-NET-3 IP
    for i in range(2):
        rec = _MockRecord(
            record_number=9101 + i,
            ts=now - timedelta(minutes=45 - i * 10),
            user="alice_lab",
            ip="203.0.113.15",
            logon_type="2",
            workstation="WORKSTATION-02",
            substatus="0xc000006a",
        )
        parsed = parse_event_record(rec, source_mode="simulation")
        if parsed:
            samples.append(parsed)

    return samples
