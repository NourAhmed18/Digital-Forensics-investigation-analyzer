
import sys
from pathlib import Path
from unittest import result
import xml.etree.ElementTree as ET
import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PARSER_DIR = PROJECT_ROOT / "parser"

sys.path.insert(0, str(PARSER_DIR))

from event_logs_parser import (
    parse_evtx_file,
    _extract_system,
    _extract_event_data,
    _extract_username,
    _normalize_timestamp,
    _parse_event,
)

SAMPLE_DIR = PROJECT_ROOT / "sample_data" / "event_logs"

EVENT_XML = """
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System>
        <Provider Name="Microsoft-Windows-Security-Auditing" />
        <EventID>4624</EventID>
        <Level>4</Level>
        <TimeCreated SystemTime="2026-12-02T10:00:00Z" />
        <EventRecordID>100</EventRecordID>
        <Channel>Security</Channel>
        <Computer>TEST-PC</Computer>
        <Security UserID="S-1-5-21-123" />
    </System>
    <EventData>
        <Data Name="TargetUserName">test_user</Data>
        <Data Name="TargetDomainName">TEST</Data>
        <Data Name="ProcessName">test.exe</Data>
    </EventData>
</Event>
"""


def test_parse_real_evtx_samples():
    sample_files = [
        SAMPLE_DIR / "Application.evtx",
        SAMPLE_DIR / "Security.evtx",
        SAMPLE_DIR / "System.evtx",
    ]

    for sample_file in sample_files:
        result = parse_evtx_file(sample_file)

        assert result["metadata"]["source_file"] == sample_file.name
        assert result["metadata"]["total_parsed"] > 0
        assert result["metadata"]["total_errors"] == 0
        assert len(result["events"]) == result["metadata"]["total_parsed"]

        for event in result["events"]:
            assert event["artifact_type"] == "windows_event"
            assert "system_event" in event
            assert "raw_record" in event


def test_extract_system():
    root = ET.fromstring(EVENT_XML)
    result = _extract_system(root)

    assert result["provider"] == "Microsoft-Windows-Security-Auditing"
    assert result["event_id"] == "4624"
    assert result["level"] == "4"
    assert result["record_id"] == "100"
    assert result["channel"] == "Security"
    assert result["computer"] == "TEST-PC"
    assert result["security_user_id"] == "S-1-5-21-123"


def test_extract_system_when_missing():
    root = ET.fromstring("""
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    </Event>
    """)

    assert _extract_system(root) == {}


def test_extract_event_data():
    root = ET.fromstring(EVENT_XML)
    fields, named_fields = _extract_event_data(root)

    assert len(fields) == 3
    assert named_fields["TargetUserName"] == "test_user"
    assert named_fields["TargetDomainName"] == "TEST"


def test_extract_repeated_event_data_fields():
    root = ET.fromstring("""
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <EventData>
            <Data Name="User">user1</Data>
            <Data Name="User">user2</Data>
        </EventData>
    </Event>
    """)

    fields, named_fields = _extract_event_data(root)

    assert len(fields) == 2
    assert named_fields["User"] == ["user1", "user2"]


def test_extract_unnamed_event_data():
    root = ET.fromstring("""
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <EventData>
            <Data>unnamed_value</Data>
        </EventData>
    </Event>
    """)

    fields, named_fields = _extract_event_data(root)

    assert fields[0]["name"] is None
    assert fields[0]["value"] == "unnamed_value"
    assert named_fields == {}


def test_extract_username():
    system_data = {"security_user_id": "S-1-5-21-123"}
    named_fields = {"TargetUserName": "test_user"}

    assert _extract_username(system_data, named_fields) == "test_user"


def test_extract_username_from_security_id():
    system_data = {"security_user_id": "S-1-5-21-123"}

    assert _extract_username(system_data, {}) == "S-1-5-21-123"


def test_extract_username_when_missing():
    assert _extract_username({}, {}) is None


def test_normalize_timestamp():
    result = _normalize_timestamp("2026-12-02T10:30:00+02:00")

    assert result == "2026-12-02T08:30:00.000000+00:00"

def test_invalid_timestamp_returns_none():
    assert _normalize_timestamp("invalid_timestamp") is None


def test_missing_timestamp_returns_none():
    assert _normalize_timestamp(None) is None


def test_parse_event():
    root = ET.fromstring(EVENT_XML)

    event = _parse_event(root, EVENT_XML, "Security.evtx")

    assert event["artifact_type"] == "windows_event"
    assert event["system_event"]["event_code"] == "4624"
    assert event["system_event"]["username"] == "test_user"
    assert event["system_event"]["hostname"] == "TEST-PC"
    assert event["raw_record"]["source_file"] == "Security.evtx"


def test_parse_missing_evtx_file(tmp_path):
    missing_file = tmp_path / "missing.evtx"

    with pytest.raises(FileNotFoundError):
        parse_evtx_file(missing_file)


def test_invalid_file_extension(tmp_path):
    invalid_file = tmp_path / "events.txt"
    invalid_file.write_text("sample", encoding="utf-8")

    with pytest.raises(ValueError):
        parse_evtx_file(invalid_file)
