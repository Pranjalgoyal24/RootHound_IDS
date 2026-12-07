"""Tests for Windows Event Log parsing, error handling, and brute-force detection."""

from __future__ import annotations

from datetime import datetime, timedelta
from unittest.mock import MagicMock

from agent import collect_logs as collect_mod
from agent.collect_logs import collect_logs, parse_event_record, validate_ip
from analyzer.detect_intrusion import detect_brute_force


class DummyEventRecord:
    """Mock Windows Event Log record compatible with win32evtlog."""

    def __init__(
        self,
        event_id: int,
        timestamp: datetime,
        username: str | None = "alice",
        ip: str | None = "198.51.100.10",
        logon_type: str = "10",
        workstation: str = "WS-01",
        substatus: str = "0xc000006a",
        record_number: int = 1,
    ) -> None:
        self.EventID = event_id
        self.TimeGenerated = timestamp
        self.RecordNumber = record_number
        inserts = ["-"] * 21
        inserts[5] = username if username is not None else "-"
        inserts[7] = "0xc000006d"
        inserts[8] = "%%2313"
        inserts[9] = substatus
        inserts[10] = logon_type
        inserts[13] = workstation
        inserts[19] = ip if ip is not None else "-"
        self.StringInserts = inserts


def _make_parsed_4625(
    ts: datetime,
    ip: str | None = "198.51.100.25",
    username: str | None = "jdoe",
    record_number: int = 1,
) -> dict:
    rec = DummyEventRecord(
        event_id=4625,
        timestamp=ts,
        username=username,
        ip=ip,
        record_number=record_number,
    )
    parsed = parse_event_record(rec)
    assert parsed is not None
    return parsed


def test_01_normal_login_activity_no_alert() -> None:
    """TEST 1: Normal / non-4625 logon activity triggers no brute-force alert."""
    now = datetime(2026, 12, 7, 10, 0, 0)
    # Event 4624 (successful logon) should be ignored by 4625 collector and detector
    rec_4624 = DummyEventRecord(event_id=4624, timestamp=now, ip="198.51.100.10")
    assert parse_event_record(rec_4624) is None

    # Single isolated failed logon (typo) must not trigger alert
    single_fail = [_make_parsed_4625(now, ip="198.51.100.10", record_number=1)]
    assert detect_brute_force(single_fail, threshold=5, window_minutes=5) == []


def test_02_three_failed_attempts_below_threshold_no_alert() -> None:
    """TEST 2: Three failed login attempts do not alert when threshold is five."""
    now = datetime(2026, 12, 7, 10, 0, 0)
    events = [
        _make_parsed_4625(now + timedelta(seconds=i * 20), record_number=10 + i)
        for i in range(3)
    ]
    alerts = detect_brute_force(events, threshold=5, window_minutes=5)
    assert alerts == []


def test_03_five_failed_attempts_within_five_minutes_triggers_alert() -> None:
    """TEST 3: Five failed attempts from same source within 5 minutes trigger alert."""
    now = datetime(2026, 12, 7, 10, 0, 0)
    events = [
        _make_parsed_4625(
            now + timedelta(seconds=i * 45),
            ip="198.51.100.99",
            username="admin_user",
            record_number=20 + i,
        )
        for i in range(5)
    ]
    alerts = detect_brute_force(events, threshold=5, window_minutes=5)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["category"] == "Brute Force"
    assert alert["source_ip"] == "198.51.100.99"
    assert alert["attempt_count"] == 5
    assert alert["mitre_id"] == "T1110.001"
    assert "do not confirm unauthorized access" in alert["description"].lower()


def test_04_spread_out_failed_attempts_outside_window_no_alert() -> None:
    """TEST 4: Five failed attempts spread across several days do not trigger alert."""
    base = datetime(2026, 12, 1, 9, 0, 0)
    events = [
        _make_parsed_4625(
            base + timedelta(days=i),
            ip="203.0.113.55",
            record_number=30 + i,
        )
        for i in range(5)
    ]
    alerts = detect_brute_force(events, threshold=5, window_minutes=5)
    assert alerts == []


def test_05_missing_source_ip_handled_gracefully() -> None:
    """TEST 5: Missing or invalid source IP is handled without crashing or faking an IP."""
    now = datetime(2026, 12, 7, 11, 0, 0)
    events = [
        _make_parsed_4625(
            now + timedelta(seconds=i * 15),
            ip=None,
            username="local_bob",
            record_number=40 + i,
        )
        for i in range(5)
    ]
    assert all(ev["source_ip"] is None for ev in events)
    alerts = detect_brute_force(events, threshold=5, window_minutes=5)
    assert len(alerts) == 1
    assert alerts[0]["source_ip"] is None
    assert "Unavailable IP" in alerts[0]["source_info"]

    # Non-IP strings with 3 dots (e.g. FQDNs) must not be accepted as valid IPs
    assert validate_ip("host.dept.corp.local") is None
    assert validate_ip("999.999.1.1") is None
    assert validate_ip("192.0.2.44") == "192.0.2.44"


def test_collect_logs_closes_handle_and_handles_access_denied(monkeypatch) -> None:
    """Verify event log handle is closed and WinError 1314 returns access_denied."""
    mock_win32 = MagicMock()
    mock_handle = object()
    mock_win32.EVENTLOG_BACKWARDS_READ = 1
    mock_win32.EVENTLOG_SEQUENTIAL_READ = 2
    mock_win32.OpenEventLog.return_value = mock_handle
    mock_win32.ReadEventLog.side_effect = [
        [DummyEventRecord(4625, datetime.now(), ip="198.51.100.77", record_number=99)],
        [],
    ]

    monkeypatch.setattr(collect_mod.platform, "system", lambda: "Windows")
    monkeypatch.setattr(collect_mod, "HAS_WIN32", True)
    monkeypatch.setattr(collect_mod, "win32evtlog", mock_win32)

    res = collect_logs(limit=10, lookback_hours=24)
    assert res["status"] == "ok"
    assert len(res["events"]) == 1
    assert res["events"][0]["source_ip"] == "198.51.100.77"
    mock_win32.CloseEventLog.assert_called_once_with(mock_handle)

    # Simulate privilege error 1314
    class FakePyWinError(Exception):
        def __init__(self, winerror: int) -> None:
            self.winerror = winerror
            super().__init__("Privilege not held")

    mock_win32.OpenEventLog.side_effect = FakePyWinError(1314)
    mock_win32.EvtQuery.side_effect = FakePyWinError(1314)
    fake_pywintypes = MagicMock()
    fake_pywintypes.error = FakePyWinError
    monkeypatch.setattr(collect_mod, "pywintypes", fake_pywintypes)

    denied = collect_logs(limit=10)
    assert denied["status"] == "access_denied"
    assert denied["events"] == []
    assert denied["error_code"] == 1314


def test_parse_event_xml_4625() -> None:
    """Verify Event ID 4625 XML from EvtRenderEventXml parses cleanly."""
    sample_xml = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
      <System>
        <EventID>4625</EventID>
        <TimeCreated SystemTime='2026-12-07T18:00:00.1234567Z'/>
        <EventRecordID>55501</EventRecordID>
      </System>
      <EventData>
        <Data Name='TargetUserName'>lab_admin</Data>
        <Data Name='Status'>0xc000006d</Data>
        <Data Name='FailureReason'>%%2313</Data>
        <Data Name='SubStatus'>0xc000006a</Data>
        <Data Name='LogonType'>10</Data>
        <Data Name='WorkstationName'>EXT-PC</Data>
        <Data Name='IpAddress'>198.51.100.88</Data>
      </EventData>
    </Event>"""
    parsed = collect_mod.parse_event_xml(sample_xml)
    assert parsed is not None
    assert parsed["event_id"] == 4625
    assert parsed["username"] == "lab_admin"
    assert parsed["source_ip"] == "198.51.100.88"
    assert parsed["logon_type"] == "10 (RemoteInteractive/RDP)"
    assert parsed["workstation"] == "EXT-PC"
