
import hashlib
import json
import sqlite3
from pathlib import Path
import pytest
import event_logs_browser.browsers.chrome as chrome_module

from event_logs_browser.browsers.chrome import (
    collect_chrome_artifacts,
    create_sqlite_snapshot,
)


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


#Successful Snapshot Creation Tests
def create_test_database(db_path):
    """Create a small SQLite database for snapshot tests."""
    connection = sqlite3.connect(db_path)

    connection.execute(
        "CREATE TABLE history (id INTEGER PRIMARY KEY, url TEXT)"
    )

    connection.executemany(
        "INSERT INTO history (url) VALUES (?)",
        [
            ("https://example.com",),
            ("https://example.org",),
        ],
    )

    connection.commit()
    connection.close()


def calculate_test_hash(file_path):
    return hashlib.sha256(file_path.read_bytes()).hexdigest()


def test_create_sqlite_snapshot_success(tmp_path):
    source_db = tmp_path / "source.sqlite"
    snapshot_db = tmp_path / "snapshot.sqlite"

    create_test_database(source_db)

    original_hash = calculate_test_hash(source_db)

    create_sqlite_snapshot(source_db, snapshot_db)

    assert snapshot_db.exists()
    assert snapshot_db.stat().st_size > 0

    # Verify that the snapshot contains the expected records.
    connection = sqlite3.connect(
        f"{snapshot_db.as_uri()}?mode=ro",
        uri=True,
    )

    rows = connection.execute(
        "SELECT url FROM history ORDER BY id"
    ).fetchall()

    connection.close()

    assert rows == [
        ("https://example.com",),
        ("https://example.org",),
    ]

    # Verify that the original database was not modified.
    assert calculate_test_hash(source_db) == original_hash

    # Verify that no temporary files were left behind.
    assert list(tmp_path.glob(".snapshot.sqlite.*.tmp")) == []


def test_create_sqlite_snapshot_missing_source(tmp_path):
    source_db = tmp_path / "missing.sqlite"
    snapshot_db = tmp_path / "snapshot.sqlite"

    with pytest.raises(FileNotFoundError):
        create_sqlite_snapshot(source_db, snapshot_db)

    assert not snapshot_db.exists()


def test_create_sqlite_snapshot_existing_destination(tmp_path):
    source_db = tmp_path / "source.sqlite"
    snapshot_db = tmp_path / "snapshot.sqlite"

    create_test_database(source_db)
    snapshot_db.write_bytes(b"existing evidence")

    with pytest.raises(FileExistsError):
        create_sqlite_snapshot(source_db, snapshot_db)

    # Existing evidence must remain unchanged.
    assert snapshot_db.read_bytes() == b"existing evidence"


def test_create_sqlite_snapshot_invalid_timeout(tmp_path):
    source_db = tmp_path / "source.sqlite"
    snapshot_db = tmp_path / "snapshot.sqlite"

    create_test_database(source_db)

    with pytest.raises(ValueError):
        create_sqlite_snapshot(
            source_db,
            snapshot_db,
            timeout_seconds=0,
        )

    assert not snapshot_db.exists()


def test_create_sqlite_snapshot_failure_cleanup(tmp_path):
    source_db = tmp_path / "invalid.sqlite"
    snapshot_db = tmp_path / "snapshot.sqlite"

    source_db.write_bytes(b"not a sqlite database")

    with pytest.raises(
        RuntimeError,
        match="DatabaseError: file is not a database",
    ):
        create_sqlite_snapshot(source_db, snapshot_db)

    assert not snapshot_db.exists()
    assert list(tmp_path.glob(".snapshot.sqlite.*.tmp")) == []
    
    
#Timeout test

def test_create_sqlite_snapshot_timeout_cleanup(tmp_path, monkeypatch):
    source_db = tmp_path / "source.sqlite"
    snapshot_db = tmp_path / "snapshot.sqlite"

    source_db.write_bytes(b"mock source")

    class FakeQueue:
        def close(self):
            pass

        def join_thread(self):
            pass

    class FakeProcess:
        def __init__(self, *args, **kwargs):
            self.terminated = False
            self.exitcode = None

        def start(self):
            pass

        def join(self, timeout=None):
            pass

        def is_alive(self):
            return not self.terminated

        def terminate(self):
            self.terminated = True
            self.exitcode = -15

    class FakeContext:
        def Queue(self):
            return FakeQueue()

        def Process(self, *args, **kwargs):
            return FakeProcess(*args, **kwargs)

    monkeypatch.setattr(
        chrome_module.multiprocessing,
        "get_context",
        lambda method: FakeContext(),
    )

    with pytest.raises(TimeoutError):
        chrome_module.create_sqlite_snapshot(
            source_db,
            snapshot_db,
            timeout_seconds=1,
        )

    assert not snapshot_db.exists()
    assert list(tmp_path.glob(".snapshot.sqlite.*.tmp")) == []
    
    
    

def test_collect_all_chrome_profiles_structure(tmp_path, monkeypatch):
    source_root = tmp_path / "Chrome User Data"
    case_dir = tmp_path / "case"

    # Create two synthetic Chrome profiles.
    for profile_name in ["Default", "Profile 1"]:
        profile_dir = source_root / profile_name
        profile_dir.mkdir(parents=True)
        (profile_dir / "History").write_bytes(b"synthetic database")

    def fake_collect(
        source_db,
        case_dir,
        browser_profile=None,
        direct_output=False
    ):
        profile_output = Path(case_dir)
        profile_output.mkdir(parents=True)

        (profile_output / "collection_metadata.json").write_text(
            "{}",
            encoding="utf-8"
        )

        return {
            "history_records": 10,
            "download_records": 2,
            "integrity_verified": True,
            "source_unchanged": True
        }

    monkeypatch.setattr(
        chrome_module,
        "collect_chrome_artifacts",
        fake_collect
    )

    result = chrome_module.collect_all_chrome_profiles(
        vss_user_data_dir=str(source_root),
        case_dir=str(case_dir)
    )

    browser_root = (
        case_dir / "historical_artifacts" / "browser" / "chrome"
    )

    # Verify the expected directory structure.
    assert (browser_root / "profiles" / "Default").is_dir()
    assert (browser_root / "profiles" / "Profile 1").is_dir()
    assert (browser_root / "summary.json").is_file()

    # Verify summary values.
    assert result["profiles_discovered"] == 2
    assert result["profiles_collected"] == 2
    assert result["profiles_failed"] == 0
    assert result["total_history_records"] == 20
    assert result["total_download_records"] == 4
    assert result["integrity_verified"] is True

    # Verify summary file contents.
    summary = json.loads(
        (browser_root / "summary.json").read_text(encoding="utf-8")
    )

    assert summary["browser"] == "Google Chrome"
    assert len(summary["profiles"]) == 2


def test_collect_all_chrome_profiles_continues_after_failure(
    tmp_path,
    monkeypatch
):
    source_root = tmp_path / "Chrome User Data"
    case_dir = tmp_path / "case"

    for profile_name in ["Default", "Profile 1"]:
        profile_dir = source_root / profile_name
        profile_dir.mkdir(parents=True)
        (profile_dir / "History").write_bytes(b"synthetic database")

    def fake_collect(
        source_db,
        case_dir,
        browser_profile=None,
        direct_output=False
    ):
        if browser_profile == "Default":
            raise RuntimeError("Simulated collection failure")

        profile_output = Path(case_dir)
        profile_output.mkdir(parents=True)

        return {
            "history_records": 5,
            "download_records": 1,
            "integrity_verified": True,
            "source_unchanged": True
        }

    monkeypatch.setattr(
        chrome_module,
        "collect_chrome_artifacts",
        fake_collect
    )

    result = chrome_module.collect_all_chrome_profiles(
        vss_user_data_dir=str(source_root),
        case_dir=str(case_dir)
    )

    assert result["profiles_discovered"] == 2
    assert result["profiles_collected"] == 1
    assert result["profiles_failed"] == 1

    assert result["failed_profiles"][0]["browser_profile"] == "Default"
    assert result["profiles"][0]["browser_profile"] == "Profile 1"

    assert result["total_history_records"] == 5
    assert result["total_download_records"] == 1
    assert result["integrity_verified"] is True
