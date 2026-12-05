import json
import sqlite3
from pathlib import Path

import pytest

from parser.database import linux_logs_writer


@pytest.fixture
def test_database(tmp_path, monkeypatch):
    database_path = tmp_path / "test_forensics.db"
    schema_path = (
        Path(__file__).resolve().parents[1]
        / "parser"
        / "database"
        / "schema.sql"
    )

    def create_connection():
        connection = sqlite3.connect(database_path)
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    connection = create_connection()

    try:
        schema = schema_path.read_text(encoding="utf-8")
        connection.executescript(schema)
        connection.commit()
    finally:
        connection.close()

    monkeypatch.setattr(
        linux_logs_writer,
        "get_connection",
        create_connection
    )

    return database_path


@pytest.fixture
def evidence_file(tmp_path):
    file_path = tmp_path / "auth.log"
    file_path.write_text(
        "Dec 03 10:30:00 ubuntu sshd[1234]: Accepted password",
        encoding="utf-8"
    )
    return file_path


@pytest.fixture
def parsed_data():
    return {
        "metadata": {
            "source_file": "auth.log",
            "total_parsed": 1,
            "total_errors": 0
        },
        "events": [
            {
                "artifact_type": "linux_system_log",
                "original_timestamp": "Dec 03 10:30:00",
                "original_timezone": None,
                "timestamp_utc": None,
                "event_description": "Linux log from sshd",
                "raw_record": {
                    "source_file": "auth.log",
                    "content": (
                        "Dec 03 10:30:00 ubuntu sshd[1234]: "
                        "Accepted password"
                    )
                },
                "linux_system_event": {
                    "event_source": "sshd",
                    "event_code": None,
                    "event_level": None,
                    "hostname": "ubuntu",
                    "username": "testuser",
                    "process": "sshd",
                    "pid": "1234",
                    "message": "Accepted password",
                    "audit_fields": {
                        "test": "preserved"
                    }
                }
            }
        ],
        "errors": []
    }


def test_store_linux_logs(test_database, evidence_file, parsed_data):
    result = linux_logs_writer.store_linux_logs(
        parsed_data,
        evidence_file,
        case_id="LINUX-TEST-01"
    )

    assert result["already_imported"] is False
    assert result["events_stored"] == 1
    assert result["parser_errors"] == 0

    connection = sqlite3.connect(test_database)

    try:
        evidence = connection.execute(
            'SELECT "file_name", "source_module" FROM "Evidence_File"'
        ).fetchone()

        artifact = connection.execute(
            'SELECT "artifact_type", "raw_record" FROM "Artifact"'
        ).fetchone()

        system_event = connection.execute(
            '''
            SELECT "event_source", "hostname", "username",
                   "message"
            FROM "System_Event"
            '''
        ).fetchone()

        assert evidence == ("auth.log", "linux_logs_parser")
        assert artifact[0] == "linux_system_log"

        saved_record = json.loads(artifact[1])
        assert saved_record["linux_system_event"]["pid"] == "1234"
        assert (
            saved_record["linux_system_event"]["audit_fields"]["test"]
            == "preserved"
        )

        assert system_event == (
            "sshd",
            "ubuntu",
            "testuser",
            "Accepted password"
        )

    finally:
        connection.close()


def test_duplicate_evidence_is_not_imported_again(
    test_database,
    evidence_file,
    parsed_data
):
    first_result = linux_logs_writer.store_linux_logs(
        parsed_data,
        evidence_file,
        case_id="LINUX-TEST-02"
    )

    second_result = linux_logs_writer.store_linux_logs(
        parsed_data,
        evidence_file,
        case_id="LINUX-TEST-02"
    )

    assert first_result["already_imported"] is False
    assert second_result["already_imported"] is True
    assert second_result["events_stored"] == 0

    connection = sqlite3.connect(test_database)

    try:
        artifact_count = connection.execute(
            'SELECT COUNT(*) FROM "Artifact"'
        ).fetchone()[0]

        evidence_count = connection.execute(
            'SELECT COUNT(*) FROM "Evidence_File"'
        ).fetchone()[0]

        assert artifact_count == 1
        assert evidence_count == 1

    finally:
        connection.close()


def test_missing_evidence_file_raises_error(parsed_data, tmp_path):
    missing_file = tmp_path / "missing.log"

    with pytest.raises(FileNotFoundError):
        linux_logs_writer.store_linux_logs(
            parsed_data,
            missing_file
        )


def test_invalid_parsed_data_raises_error(evidence_file):
    with pytest.raises(ValueError):
        linux_logs_writer.store_linux_logs(
            {"metadata": {}},
            evidence_file
        )
