
import json
import sqlite3
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PARSER_DIR = PROJECT_ROOT / "parser"

sys.path.insert(0, str(PARSER_DIR))

from database import host_writer


@pytest.fixture
def host_test_context(tmp_path, monkeypatch):

    db_path = tmp_path / "test_forensics.db"

    def fake_get_connection():
        connection = sqlite3.connect(db_path)
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    monkeypatch.setattr(
        host_writer,
        "get_connection",
        fake_get_connection
    )

    schema_path = PROJECT_ROOT / "parser" / "database" / "schema.sql"

    with sqlite3.connect(db_path) as connection:
        connection.executescript(
            schema_path.read_text(encoding="utf-8")
        )

    source_file = tmp_path / "host_info.json"

    raw_data = {
        "schema_version": "1.0",
        "collected_at_utc": "2026-12-02T10:00:00+00:00",
        "hostname": "TEST-PC",
        "username": "test_user",
        "operating_system": {
            "system": "Windows",
            "release": "11",
            "version": "10.0.22631",
            "distribution": "Windows 11",
            "architecture": "64bit",
            "python_version": "3.12.0"
        },
        "privilege": {
            "is_privileged": True,
            "check_method": "administrator_check"
        },
        "environment": {
            "process_id": 1234,
            "working_directory": "C:\\Users\\test_user"
        }
    }

    source_file.write_text(
        json.dumps(raw_data),
        encoding="utf-8"
    )

    parsed_data = {
        "metadata": {
            "artifact_type": "host_info",
            "schema_version": "1.0",
            "collected_at_utc": "2026-12-02T10:00:00+00:00",
            "hostname": "TEST-PC",
            "source_tool": "collector-agent"
        },
        "host_info": {
            **raw_data,
            "raw_record": raw_data
        }
    }

    return db_path, source_file, parsed_data


def test_store_host_info(host_test_context):

    db_path, source_file, parsed_data = host_test_context

    result = host_writer.store_host_info(
        parsed_data,
        source_file
    )

    assert result["host_records_stored"] == 1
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

        metadata_count = connection.execute(
            'SELECT COUNT(*) FROM "Collector_Metadata"'
        ).fetchone()[0]

    assert case_count == 1
    assert evidence_count == 1
    assert artifact_count == 1
    assert metadata_count == 1


def test_repeated_import_does_not_duplicate_records(host_test_context):

    db_path, source_file, parsed_data = host_test_context

    first_result = host_writer.store_host_info(
        parsed_data,
        source_file
    )

    second_result = host_writer.store_host_info(
        parsed_data,
        source_file
    )

    assert first_result["host_records_stored"] == 1
    assert second_result["already_imported"] is True
    assert second_result["evidence_id"] == first_result["evidence_id"]
    assert second_result["host_records_stored"] == 0

    with sqlite3.connect(db_path) as connection:

        evidence_count = connection.execute(
            'SELECT COUNT(*) FROM "Evidence_File"'
        ).fetchone()[0]

        artifact_count = connection.execute(
            'SELECT COUNT(*) FROM "Artifact"'
        ).fetchone()[0]

        metadata_count = connection.execute(
            'SELECT COUNT(*) FROM "Collector_Metadata"'
        ).fetchone()[0]

    assert evidence_count == 1
    assert artifact_count == 1
    assert metadata_count == 1


def test_existing_case_is_preserved(host_test_context):

    db_path, source_file, parsed_data = host_test_context

    case_id = "EXISTING-HOST-CASE"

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

    result = host_writer.store_host_info(
        parsed_data,
        source_file,
        case_id=case_id
    )

    assert result["host_records_stored"] == 1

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


def test_missing_source_file_raises_error(host_test_context):

    _, source_file, parsed_data = host_test_context

    missing_file = source_file.parent / "missing_host.json"

    with pytest.raises(FileNotFoundError):
        host_writer.store_host_info(
            parsed_data,
            missing_file
        )
