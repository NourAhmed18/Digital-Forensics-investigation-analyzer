
import sqlite3
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PARSER_DIR = PROJECT_ROOT / "parser"

sys.path.insert(0, str(PARSER_DIR))

from database import memory_writer


@pytest.fixture
def memory_test_context(tmp_path, monkeypatch):

    db_path = tmp_path / "test_forensics.db"

    def fake_get_connection():
        connection = sqlite3.connect(db_path)
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    monkeypatch.setattr(
        memory_writer,
        "get_connection",
        fake_get_connection
    )

    schema_path = PROJECT_ROOT / "parser" / "database" / "schema.sql"

    with sqlite3.connect(db_path) as connection:
        connection.executescript(
            schema_path.read_text(encoding="utf-8")
        )

    source_file = tmp_path / "memory_metadata.json"

    source_file.write_text(
        '{"memory_acquisition": {"file_name": "memory.raw"}}',
        encoding="utf-8"
    )

    parsed_data = {
        "memory_acquisition": {
            "file_name": "memory.raw",
            "operating_system": "Windows 11",
            "collection_tool": "Test Tool",
            "verification_timestamp_utc": "2026-12-02T10:00:00+00:00"
        }
    }

    return db_path, source_file, parsed_data


def test_store_memory_acquisition(memory_test_context):

    db_path, source_file, parsed_data = memory_test_context

    result = memory_writer.store_memory_acquisition(
        parsed_data,
        source_file
    )

    assert result["memory_records_stored"] == 1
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

    assert case_count == 1
    assert evidence_count == 1
    assert artifact_count == 1


def test_repeated_import_does_not_duplicate_records(memory_test_context):

    db_path, source_file, parsed_data = memory_test_context

    first_result = memory_writer.store_memory_acquisition(
        parsed_data,
        source_file
    )

    second_result = memory_writer.store_memory_acquisition(
        parsed_data,
        source_file
    )

    assert first_result["memory_records_stored"] == 1
    assert second_result["already_imported"] is True
    assert second_result["evidence_id"] == first_result["evidence_id"]
    assert second_result["memory_records_stored"] == 0

    with sqlite3.connect(db_path) as connection:

        evidence_count = connection.execute(
            'SELECT COUNT(*) FROM "Evidence_File"'
        ).fetchone()[0]

        artifact_count = connection.execute(
            'SELECT COUNT(*) FROM "Artifact"'
        ).fetchone()[0]

    assert evidence_count == 1
    assert artifact_count == 1


def test_existing_case_is_preserved(memory_test_context):

    db_path, source_file, parsed_data = memory_test_context

    case_id = "EXISTING-MEMORY-CASE"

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

    result = memory_writer.store_memory_acquisition(
        parsed_data,
        source_file,
        case_id=case_id
    )

    assert result["memory_records_stored"] == 1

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


def test_missing_source_file_raises_error(memory_test_context):

    _, source_file, parsed_data = memory_test_context

    missing_file = source_file.parent / "missing.json"

    with pytest.raises(FileNotFoundError):
        memory_writer.store_memory_acquisition(
            parsed_data,
            missing_file
        )


def test_metadata_hash_is_stored_correctly(memory_test_context):
    import hashlib

    db_path, source_file, parsed_data = memory_test_context

    expected_hash = hashlib.sha256(
        source_file.read_bytes()
    ).hexdigest()

    memory_writer.store_memory_acquisition(
        parsed_data,
        source_file
    )

    with sqlite3.connect(db_path) as connection:
        stored_hash = connection.execute(
            'SELECT sha256_hash FROM "Evidence_File"'
        ).fetchone()[0]

        integrity_status = connection.execute(
            'SELECT integrity_status FROM "Evidence_File"'
        ).fetchone()[0]

    assert stored_hash == expected_hash
    assert integrity_status == "hash_calculated"


def test_dump_hash_is_preserved_in_raw_record(memory_test_context):
    import json

    db_path, source_file, parsed_data = memory_test_context

    dump_hash = "a" * 64
    parsed_data["memory_acquisition"]["sha256"] = dump_hash

    memory_writer.store_memory_acquisition(
        parsed_data,
        source_file
    )

    with sqlite3.connect(db_path) as connection:
        raw_record = connection.execute(
            'SELECT raw_record FROM "Artifact"'
        ).fetchone()[0]

    stored_record = json.loads(raw_record)

    assert stored_record["sha256"] == dump_hash
