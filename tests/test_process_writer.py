
import sys
import sqlite3
import hashlib
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PARSER_DIR = PROJECT_ROOT / "parser"

sys.path.insert(0, str(PARSER_DIR))

from process_parser import parse_processes
from database import db
from database.process_writer import store_processes


SAMPLE_FILE = PROJECT_ROOT / "sample_data" / "processes_sample.json"


def test_store_processes_in_database(tmp_path, monkeypatch):
    temporary_db = tmp_path / "test_forensics.db"
    monkeypatch.setattr(db, "DATABASE_PATH", temporary_db)

    db.initialize_database()

    parsed_data = parse_processes(SAMPLE_FILE)

    result = store_processes(
        parsed_data,
        source_file=SAMPLE_FILE,
        case_id="WRITER-TEST"
    )

    connection = sqlite3.connect(temporary_db)

    try:
        process_count = connection.execute(
            'SELECT COUNT(*) FROM "Process"'
        ).fetchone()[0]

        artifact_count = connection.execute(
            'SELECT COUNT(*) FROM "Artifact"'
        ).fetchone()[0]

        evidence_count = connection.execute(
            'SELECT COUNT(*) FROM "Evidence_File"'
        ).fetchone()[0]

        case_count = connection.execute(
            'SELECT COUNT(*) FROM "Case" WHERE caseID = ?',
            ("WRITER-TEST",)
        ).fetchone()[0]

        foreign_key_errors = connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

    finally:
        connection.close()

    assert result["processes_stored"] == 288
    assert process_count == 288
    assert artifact_count == 288
    assert evidence_count == 1
    assert case_count == 1
    assert foreign_key_errors == []

    expected_hash = hashlib.sha256(
        SAMPLE_FILE.read_bytes()
    ).hexdigest()

    assert result["sha256"] == expected_hash


def test_repeated_import_does_not_duplicate_records(tmp_path, monkeypatch):
    temporary_db = tmp_path / "test_forensics.db"
    monkeypatch.setattr(db, "DATABASE_PATH", temporary_db)

    db.initialize_database()

    parsed_data = parse_processes(SAMPLE_FILE)

    first_result = store_processes(
        parsed_data,
        source_file=SAMPLE_FILE,
        case_id="REPEATED-IMPORT-TEST"
    )

    second_result = store_processes(
        parsed_data,
        source_file=SAMPLE_FILE,
        case_id="REPEATED-IMPORT-TEST"
    )

    connection = sqlite3.connect(temporary_db)

    try:
        process_count = connection.execute(
            'SELECT COUNT(*) FROM "Process"'
        ).fetchone()[0]

        artifact_count = connection.execute(
            'SELECT COUNT(*) FROM "Artifact"'
        ).fetchone()[0]

        evidence_count = connection.execute(
            'SELECT COUNT(*) FROM "Evidence_File"'
        ).fetchone()[0]

        case_count = connection.execute(
            'SELECT COUNT(*) FROM "Case" WHERE caseID = ?',
            ("REPEATED-IMPORT-TEST",)
        ).fetchone()[0]

    finally:
        connection.close()

    assert first_result["processes_stored"] == 288
    assert second_result["already_imported"] is True
    assert second_result["processes_stored"] == 0
    assert second_result["evidence_id"] == first_result["evidence_id"]

    assert process_count == 288
    assert artifact_count == 288
    assert evidence_count == 1
    assert case_count == 1


def test_existing_case_is_preserved(tmp_path, monkeypatch):
    temporary_db = tmp_path / "test_forensics.db"
    monkeypatch.setattr(db, "DATABASE_PATH", temporary_db)

    db.initialize_database()

    connection = sqlite3.connect(temporary_db)

    connection.execute("""
        INSERT INTO "Case" (
            caseID, case_name, description, hostname,
            os_name, os_version, created_at, status
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        "EXISTING-CASE",
        "Original Case Name",
        "Original Description",
        "HOST-01",
        "Windows",
        "11",
        "2026-01-01T10:00:00+00:00",
        "active"
    ))

    connection.commit()
    connection.close()

    parsed_data = parse_processes(SAMPLE_FILE)

    store_processes(
        parsed_data,
        source_file=SAMPLE_FILE,
        case_id="EXISTING-CASE"
    )

    connection = sqlite3.connect(temporary_db)

    try:
        case = connection.execute(
            'SELECT case_name, description, hostname, status '
            'FROM "Case" WHERE caseID = ?',
            ("EXISTING-CASE",)
        ).fetchone()

    finally:
        connection.close()

    assert case == (
        "Original Case Name",
        "Original Description",
        "HOST-01",
        "active"
    )


def test_original_and_utc_timestamps_are_preserved(tmp_path, monkeypatch):
    temporary_db = tmp_path / "test_forensics.db"
    monkeypatch.setattr(db, "DATABASE_PATH", temporary_db)

    db.initialize_database()

    source_file = tmp_path / "process_sample.json"

    source_file.write_text(
        """
        {
            "artifact_type": "processes",
            "processes": [
                {
                    "pid": 100,
                    "ppid": 50,
                    "name": "test.exe",
                    "create_time_utc": "2026-12-02T10:30:00+02:00"
                }
            ]
        }
        """,
        encoding="utf-8"
    )

    parsed_data = parse_processes(source_file)

    store_processes(
        parsed_data,
        source_file=source_file,
        case_id="TIMESTAMP-TEST"
    )

    connection = sqlite3.connect(temporary_db)

    try:
        timestamp_data = connection.execute("""
            SELECT
                original_timestamp,
                original_timezone,
                timestamp_utc
            FROM "Artifact"
            WHERE artifact_type = 'process'
        """).fetchone()

    finally:
        connection.close()

    assert timestamp_data == (
        "2026-12-02T10:30:00+02:00",
        "+02:00",
        "2026-12-02T08:30:00.000000+00:00"
    )
