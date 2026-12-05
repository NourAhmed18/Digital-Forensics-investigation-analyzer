
import sys
import json
import sqlite3
from pathlib import Path

import pytest


# Add project root to Python path
PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from parser.database import db
from parser.database.browser_writer import (
    store_browser_records,
    export_browser_json,
)


@pytest.fixture
def test_db(tmp_path, monkeypatch):
    database_path = tmp_path / "test_forensics.db"

    monkeypatch.setattr(db, "DATABASE_PATH", database_path)

    db.initialize_database()

    return database_path


@pytest.fixture
def source_file(tmp_path):
    path = tmp_path / "History"
    path.write_bytes(b"sample browser evidence database")
    return path


@pytest.fixture
def browser_records():
    return [
        {
            "record_type": "visit",
            "url": "https://example.com",
            "page_title": "Example Website",
            "visit_count": 5,
            "original_timestamp": "13300000000000000",
            "timestamp_utc": "2026-12-02T08:00:00+00:00",
            "download_path": None,
            "mime_type": None,
            "file_size": None,
        },
        {
            "record_type": "download",
            "url": "https://example.com/file.pdf",
            "page_title": None,
            "visit_count": None,
            "original_timestamp": "13300000000000001",
            "timestamp_utc": "2026-12-02T08:01:00+00:00",
            "download_path": "C:/Downloads/file.pdf",
            "mime_type": "application/pdf",
            "file_size": 2048,
        },
    ]


def test_store_browser_records(
    test_db, source_file, browser_records
):
    result = store_browser_records(
        browser_records,
        source_file,
        "chrome",
        "Default",
        "CASE-BROWSER-01",
    )

    assert result["records_stored"] == 2
    assert result["already_imported"] is False
    assert result["sha256"]

    connection = sqlite3.connect(test_db)

    try:
        evidence_count = connection.execute(
            'SELECT COUNT(*) FROM "Evidence_File"'
        ).fetchone()[0]

        artifact_count = connection.execute(
            'SELECT COUNT(*) FROM "Artifact"'
        ).fetchone()[0]

        browser_count = connection.execute(
            'SELECT COUNT(*) FROM "Browser_History"'
        ).fetchone()[0]

        assert evidence_count == 1
        assert artifact_count == 2
        assert browser_count == 2

    finally:
        connection.close()


def test_visit_and_download_fields_are_preserved(
    test_db, source_file, browser_records
):
    store_browser_records(
        browser_records,
        source_file,
        "chrome",
        "Default",
        "CASE-BROWSER-02",
    )

    connection = sqlite3.connect(test_db)
    connection.row_factory = sqlite3.Row

    try:
        rows = connection.execute("""
            SELECT *
            FROM "Browser_History"
            ORDER BY record_type
        """).fetchall()

        download = next(
            row for row in rows
            if row["record_type"] == "download"
        )

        visit = next(
            row for row in rows
            if row["record_type"] == "visit"
        )

        assert visit["url"] == "https://example.com"
        assert visit["visited_at"] == "2026-12-02T08:00:00+00:00"

        assert download["download_path"] == "C:/Downloads/file.pdf"
        assert download["mime_type"] == "application/pdf"
        assert download["file_size"] == 2048
        assert download["download_started_at"] == "2026-12-02T08:01:00+00:00"

    finally:
        connection.close()


def test_repeated_import_does_not_duplicate(
    test_db, source_file, browser_records
):
    first = store_browser_records(
        browser_records,
        source_file,
        "chrome",
        "Default",
        "CASE-BROWSER-03",
    )

    second = store_browser_records(
        browser_records,
        source_file,
        "chrome",
        "Default",
        "CASE-BROWSER-03",
    )

    assert first["already_imported"] is False
    assert second["already_imported"] is True
    assert second["evidence_id"] == first["evidence_id"]
    assert second["records_stored"] == 0

    connection = sqlite3.connect(test_db)

    try:
        count = connection.execute(
            'SELECT COUNT(*) FROM "Browser_History"'
        ).fetchone()[0]

        assert count == 2

    finally:
        connection.close()


def test_existing_case_is_preserved(
    test_db, source_file, browser_records
):
    connection = sqlite3.connect(test_db)

    connection.execute("""
        INSERT INTO "Case" (
            caseID, case_name, description, status
        )
        VALUES (?, ?, ?, ?)
    """, (
        "CASE-BROWSER-04",
        "Original Case",
        "Existing description",
        "active",
    ))

    connection.commit()
    connection.close()

    store_browser_records(
        browser_records,
        source_file,
        "chrome",
        "Default",
        "CASE-BROWSER-04",
    )

    connection = sqlite3.connect(test_db)

    try:
        case = connection.execute("""
            SELECT case_name, description, status
            FROM "Case"
            WHERE caseID = ?
        """, ("CASE-BROWSER-04",)).fetchone()

        assert case == (
            "Original Case",
            "Existing description",
            "active",
        )

    finally:
        connection.close()


def test_missing_source_file_raises_error(
    test_db, browser_records, tmp_path
):
    missing_file = tmp_path / "missing_History"

    with pytest.raises(FileNotFoundError):
        store_browser_records(
            browser_records,
            missing_file,
            "chrome",
        )


def test_unsupported_browser_raises_error(
    test_db, source_file, browser_records
):
    with pytest.raises(ValueError):
        store_browser_records(
            browser_records,
            source_file,
            "unsupported",
        )


def test_unsupported_record_type_rolls_back(
    test_db, source_file
):
    records = [
        {
            "record_type": "unknown",
            "url": "https://example.com",
        }
    ]

    with pytest.raises(ValueError):
        store_browser_records(
            records,
            source_file,
            "chrome",
            case_id="CASE-BROWSER-ROLLBACK",
        )

    connection = sqlite3.connect(test_db)

    try:
        evidence_count = connection.execute(
            'SELECT COUNT(*) FROM "Evidence_File"'
        ).fetchone()[0]

        artifact_count = connection.execute(
            'SELECT COUNT(*) FROM "Artifact"'
        ).fetchone()[0]

        assert evidence_count == 0
        assert artifact_count == 0

    finally:
        connection.close()


def test_export_browser_json(
    tmp_path, browser_records
):
    output_path = tmp_path / "browser_artifacts.json"

    result = export_browser_json(
        browser_records,
        output_path,
        "chrome",
        "Default",
        "History",
        "CASE-BROWSER-05",
    )

    assert output_path.exists()
    assert result["records_exported"] == 2

    with output_path.open("r", encoding="utf-8") as file:
        data = json.load(file)

    assert data["artifact_category"] == "browser"
    assert data["case_id"] == "CASE-BROWSER-05"
    assert data["browser_name"] == "chrome"
    assert data["profile_name"] == "Default"
    assert data["total_records"] == 2
    assert len(data["records"]) == 2

    assert data["records"][0]["browser_name"] == "chrome"
    assert data["records"][0]["profile_name"] == "Default"


def test_export_does_not_modify_source_records(
    tmp_path, browser_records
):
    original_records = json.loads(json.dumps(browser_records))

    export_browser_json(
        browser_records,
        tmp_path / "browser_artifacts.json",
        "firefox",
        "default-release",
    )

    assert browser_records == original_records
