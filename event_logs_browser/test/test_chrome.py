
import hashlib
import json
import sqlite3

import pytest

from event_logs_browser.browsers.chrome import collect_chrome_artifacts


def sha256_file(file_path):
    """Calculate SHA-256 to verify that the original database was not changed."""
    digest = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def test_collect_chrome_artifacts(chromium_history_db, tmp_path):
    """
    Test Chrome artifact collection using a synthetic History database.

    Verify that:
    - The collector creates the expected evidence files.
    - Browsing history and downloads are extracted.
    - The original database remains unchanged.
    - The copied database is a valid SQLite database.
    """

    source_db = chromium_history_db
    case_dir = tmp_path / "case"

    original_hash = sha256_file(source_db)

    result = collect_chrome_artifacts(
        source_db=source_db,
        case_dir=case_dir
    )

    output_dir = case_dir / "historical_artifacts" / "browser" / "chrome"

    evidence_db = output_dir / "evidence" / "History"
    history_json = output_dir / "history.json"
    downloads_json = output_dir / "downloads.json"
    metadata_json = output_dir / "collection_metadata.json"

    # Check that all expected output files were created.
    assert evidence_db.exists()
    assert history_json.exists()
    assert downloads_json.exists()
    assert metadata_json.exists()

    # Check extracted browsing history.
    with open(history_json, encoding="utf-8") as file:
        history = json.load(file)

    assert len(history) == 1
    assert history[0]["url"] == "https://example.com"

    # Check extracted downloads.
    with open(downloads_json, encoding="utf-8") as file:
        downloads = json.load(file)

    assert len(downloads) == 1
    assert downloads[0]["target_path"] == "C:/Downloads/test.pdf"

    # Verify that the original source database was not modified.
    assert sha256_file(source_db) == original_hash

    # Verify the snapshot hash recorded by the collector.
    with open(metadata_json, encoding="utf-8") as file:
        metadata = json.load(file)

    assert sha256_file(evidence_db) == metadata["snapshot_sha256"]

    # Verify that the collector confirmed the original was unchanged.
    assert metadata["source_unchanged"] is True
    assert metadata["source_sha256_before"] == original_hash
    assert metadata["source_sha256_after"] == original_hash

    # Verify that the copied database is a valid SQLite database.
    connection = sqlite3.connect(evidence_db)

    integrity_result = connection.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0]

    connection.close()

    assert integrity_result == "ok"


def test_chrome_missing_database(tmp_path):
    """
    Test the collector's behavior when the source History database
    does not exist.

    The collector should raise FileNotFoundError and should not
    create a misleading evidence package.
    """

    missing_db = tmp_path / "missing" / "History"
    case_dir = tmp_path / "case"

    with pytest.raises(FileNotFoundError):
        collect_chrome_artifacts(
            source_db=missing_db,
            case_dir=case_dir
        )

    assert not case_dir.exists()
