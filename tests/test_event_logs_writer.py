
import json
import sqlite3
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PARSER_DIR = PROJECT_ROOT / "parser"

sys.path.insert(0, str(PARSER_DIR))

from database import event_logs_writer


@pytest.fixture
def event_logs_test_context(tmp_path, monkeypatch):

    db_path = tmp_path / "test_forensics.db"

    def fake_get_connection():
        connection = sqlite3.connect(db_path)
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    monkeypatch.setattr(
        event_logs_writer,
        "get_connection",
        fake_get_connection
    )

    schema_path = (
        PROJECT_ROOT / "parser" / "database" / "schema.sql"
    )

    with sqlite3.connect(db_path) as connection:
        connection.executescript(
            schema_path.read_text(encoding="utf-8")
        )

    source_file = tmp_path / "System.evtx"
    source_file.write_bytes(b"Sample EVTX evidence content")

    parsed_data = {
        "metadata": {
            "source_file": "System.evtx",
            "total_parsed": 2,
            "total_errors": 1
        },
        "events": [
            {
                "artifact_type": "windows_event",
                "original_timestamp": "2026-12-02T10:00:00Z",
                "original_timezone": "UTC",
                "timestamp_utc": "2026-12-02T10:00:00+00:00",
                "event_description": "Windows Event 4624 from Microsoft-Windows-Security-Auditing",
                "raw_record": {
                    "source_file": "System.evtx",
                    "system": {
                        "event_id": "4624",
                        "provider": "Microsoft-Windows-Security-Auditing",
                        "computer": "TEST-PC"
                    },
                    "event_data": [],
                    "named_event_data": {
                        "TargetUserName": "test_user"
                    },
                    "unnamed_event_data": [],
                    "user_data": None,
                    "xml": "<Event>Sample Event 1</Event>"
                },
                "system_event": {
                    "event_source": "Microsoft-Windows-Security-Auditing",
                    "event_code": "4624",
                    "event_level": "Information",
                    "hostname": "TEST-PC",
                    "username": "test_user",
                    "message": "Successful logon"
                }
            },
            {
                "artifact_type": "windows_event",
                "original_timestamp": "2026-12-02T10:05:00Z",
                "original_timezone": "UTC",
                "timestamp_utc": "2026-12-02T10:05:00+00:00",
                "event_description": "Windows Event 4634 from Microsoft-Windows-Security-Auditing",
                "raw_record": {
                    "source_file": "System.evtx",
                    "system": {
                        "event_id": "4634",
                        "provider": "Microsoft-Windows-Security-Auditing",
                        "computer": "TEST-PC"
                    },
                    "event_data": [],
                    "named_event_data": {},
                    "unnamed_event_data": [],
                    "user_data": None,
                    "xml": "<Event>Sample Event 2</Event>"
                },
                "system_event": {
                    "event_source": "Microsoft-Windows-Security-Auditing",
                    "event_code": "4634",
                    "event_level": "Information",
                    "hostname": "TEST-PC",
                    "username": None,
                    "message": "Logoff event"
                }
            }
        ],
        "errors": [
            {
                "record_index": 3,
                "error": "Sample parsing error"
            }
        ]
    }

    return db_path, source_file, parsed_data


def test_store_event_logs(event_logs_test_context):

    db_path, source_file, parsed_data = event_logs_test_context

    result = event_logs_writer.store_event_logs(
        parsed_data,
        source_file
    )

    assert result["events_stored"] == 2
    assert result["parser_errors"] == 1
    assert result["already_imported"] is False
    assert result["sha256"] is not None

    with sqlite3.connect(db_path) as connection:

        case_count = connection.execute(
            'SELECT COUNT(*) FROM "Case"'
        ).fetchone()[0]

        evidence_count = connection.execute(
            'SELECT COUNT(*) FROM "Evidence_File"'
        ).fetchone()[0]

        artifact_count = connection.execute(
            'SELECT COUNT(*) FROM "Artifact"'
        ).fetchone()[0]

        system_event_count = connection.execute(
            'SELECT COUNT(*) FROM "System_Event"'
        ).fetchone()[0]

        foreign_key_errors = connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

    assert case_count == 1
    assert evidence_count == 1
    assert artifact_count == 2
    assert system_event_count == 2
    assert foreign_key_errors == []


def test_system_event_data_is_preserved(event_logs_test_context):

    db_path, source_file, parsed_data = event_logs_test_context

    event_logs_writer.store_event_logs(
        parsed_data,
        source_file
    )

    with sqlite3.connect(db_path) as connection:

        stored_event = connection.execute("""
            SELECT event_source, event_code,
                   event_level, hostname, username, message
            FROM "System_Event"
            WHERE event_code = '4624'
        """).fetchone()

    assert stored_event == (
        "Microsoft-Windows-Security-Auditing",
        "4624",
        "Information",
        "TEST-PC",
        "test_user",
        "Successful logon"
    )


def test_repeated_import_does_not_duplicate_records(
    event_logs_test_context
):

    db_path, source_file, parsed_data = event_logs_test_context

    first_result = event_logs_writer.store_event_logs(
        parsed_data,
        source_file
    )

    second_result = event_logs_writer.store_event_logs(
        parsed_data,
        source_file
    )

    assert first_result["events_stored"] == 2
    assert second_result["already_imported"] is True
    assert second_result["evidence_id"] == first_result["evidence_id"]
    assert second_result["events_stored"] == 0

    with sqlite3.connect(db_path) as connection:

        evidence_count = connection.execute(
            'SELECT COUNT(*) FROM "Evidence_File"'
        ).fetchone()[0]

        artifact_count = connection.execute(
            'SELECT COUNT(*) FROM "Artifact"'
        ).fetchone()[0]

        system_event_count = connection.execute(
            'SELECT COUNT(*) FROM "System_Event"'
        ).fetchone()[0]

    assert evidence_count == 1
    assert artifact_count == 2
    assert system_event_count == 2


def test_existing_case_is_preserved(event_logs_test_context):

    db_path, source_file, parsed_data = event_logs_test_context

    case_id = "EXISTING-EVENT-CASE"

    with sqlite3.connect(db_path) as connection:
        connection.execute("""
            INSERT INTO "Case" (
                caseID, case_name, description, hostname,
                os_name, os_version, created_at, status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            case_id,
            "Original Case",
            "Original Description",
            "Original Host",
            "Original OS",
            "Original Version",
            "2026-01-01T00:00:00+00:00",
            "active"
        ))

    result = event_logs_writer.store_event_logs(
        parsed_data,
        source_file,
        case_id=case_id
    )

    assert result["events_stored"] == 2

    with sqlite3.connect(db_path) as connection:

        case_record = connection.execute("""
            SELECT case_name, description, hostname,
                   os_name, os_version, status
            FROM "Case"
            WHERE caseID = ?
        """, (case_id,)).fetchone()

        case_count = connection.execute(
            'SELECT COUNT(*) FROM "Case" WHERE caseID = ?',
            (case_id,)
        ).fetchone()[0]

    assert case_count == 1

    assert case_record == (
        "Original Case",
        "Original Description",
        "Original Host",
        "Original OS",
        "Original Version",
        "active"
    )


def test_missing_source_file_raises_error(event_logs_test_context):

    _, source_file, parsed_data = event_logs_test_context

    missing_file = source_file.parent / "missing.evtx"

    with pytest.raises(FileNotFoundError):
        event_logs_writer.store_event_logs(
            parsed_data,
            missing_file
        )
