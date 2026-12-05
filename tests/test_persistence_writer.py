
import sqlite3
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PARSER_DIR = PROJECT_ROOT / "parser"

sys.path.insert(0, str(PARSER_DIR))

from persistence_parser import parse_persistence_file
from database import persistence_writer


@pytest.fixture
def persistence_test_context(tmp_path, monkeypatch):

    db_path = tmp_path / "test_forensics.db"

    def fake_get_connection():
        connection = sqlite3.connect(db_path)
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    monkeypatch.setattr(
        persistence_writer,
        "get_connection",
        fake_get_connection
    )

    schema_path = PROJECT_ROOT / "parser" / "database" / "schema.sql"

    with sqlite3.connect(db_path) as connection:
        connection.executescript(
            schema_path.read_text(encoding="utf-8")
        )

    source_file = (
        PROJECT_ROOT / "sample_data" / "persistence_sample.json"
    )

    parsed_data = parse_persistence_file(source_file)

    return db_path, source_file, parsed_data


def test_persistence_writer(persistence_test_context):

    db_path, source_file, parsed_data = persistence_test_context

    result = persistence_writer.store_persistence_artifacts(
        parsed_data,
        source_file
    )

    assert result["artifacts_stored"] == 30
    assert result["registry_stored"] == 27
    assert result["startup_stored"] == 3

    with sqlite3.connect(db_path) as connection:

        artifact_count = connection.execute(
            'SELECT COUNT(*) FROM "Artifact"'
        ).fetchone()[0]

        persistence_count = connection.execute(
            'SELECT COUNT(*) FROM "Persistence_Artifact"'
        ).fetchone()[0]

        foreign_key_errors = connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

    assert artifact_count == 30
    assert persistence_count == 30
    assert foreign_key_errors == []


def test_repeated_import_does_not_duplicate_records(
    persistence_test_context
):

    db_path, source_file, parsed_data = persistence_test_context

    first_result = persistence_writer.store_persistence_artifacts(
        parsed_data,
        source_file
    )

    second_result = persistence_writer.store_persistence_artifacts(
        parsed_data,
        source_file
    )

    assert first_result["artifacts_stored"] == 30
    assert second_result["already_imported"] is True
    assert second_result["evidence_id"] == first_result["evidence_id"]
    assert second_result["artifacts_stored"] == 0

    with sqlite3.connect(db_path) as connection:

        evidence_count = connection.execute(
            'SELECT COUNT(*) FROM "Evidence_File"'
        ).fetchone()[0]

        artifact_count = connection.execute(
            'SELECT COUNT(*) FROM "Artifact"'
        ).fetchone()[0]

        persistence_count = connection.execute(
            'SELECT COUNT(*) FROM "Persistence_Artifact"'
        ).fetchone()[0]

    assert evidence_count == 1
    assert artifact_count == 30
    assert persistence_count == 30


def test_existing_case_is_preserved(persistence_test_context):

    db_path, source_file, parsed_data = persistence_test_context

    case_id = "EXISTING-PERSISTENCE-CASE"

    with sqlite3.connect(db_path) as connection:
        connection.execute("""
            INSERT INTO "Case" (
                caseID, case_name, description, hostname,
                os_name, os_version, created_at, status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            case_id,
            "Original Case Name",
            "Original Description",
            "Original Host",
            "Original OS",
            "Original Version",
            "2026-01-01T00:00:00+00:00",
            "active"
        ))

    result = persistence_writer.store_persistence_artifacts(
        parsed_data,
        source_file,
        case_id=case_id
    )

    assert result["artifacts_stored"] == 30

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
        "Original Case Name",
        "Original Description",
        "Original Host",
        "Original OS",
        "Original Version",
        "active"
    )
