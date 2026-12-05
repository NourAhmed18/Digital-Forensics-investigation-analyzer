
import hashlib
import json
import sqlite3
from pathlib import Path
import pytest
from unittest.mock import patch, MagicMock
from event_logs_browser.browsers.edge import (
    collect_edge_artifacts,
    collect_all_edge_profiles,
    create_sqlite_snapshot,
)

def sha256_file(file_path):
    """Calculate SHA-256 to verify that the original database was not changed."""
    digest = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def test_collect_edge_artifacts(chromium_history_db, tmp_path):
    """
    Test Edge artifact collection using a synthetic History database.
    """

    source_db = chromium_history_db
    case_dir = tmp_path / "case"

    original_hash = sha256_file(source_db)

    result = collect_edge_artifacts(
        source_db=source_db,
        case_dir=case_dir
    )

    output_dir = case_dir / "historical_artifacts" / "browser" / "edge"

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

    # Load collection metadata.
    with open(metadata_json, encoding="utf-8") as file:
        metadata = json.load(file)

    # Verify that the original database was not modified.
    assert sha256_file(source_db) == original_hash
    assert result["source_unchanged"] is True
    assert metadata["source_unchanged"] is True

    # Verify source hashes before and after collection.
    assert metadata["source_sha256_before"] == original_hash
    assert metadata["source_sha256_after"] == original_hash

    # Verify the snapshot hash recorded by the collector.
    assert sha256_file(evidence_db) == metadata["snapshot_sha256"]

    # Verify that the copied database is a valid SQLite database.
    connection = sqlite3.connect(evidence_db)

    integrity_result = connection.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0]

    connection.close()

    assert integrity_result == "ok"


def test_edge_missing_database(tmp_path):
    """
    Test the collector's behavior when the source History database
    does not exist.

    The collector should raise FileNotFoundError and should not
    create a misleading evidence package.
    """

    missing_db = tmp_path / "missing" / "History"
    case_dir = tmp_path / "case"

    with pytest.raises(FileNotFoundError):
        collect_edge_artifacts(
            source_db=missing_db,
            case_dir=case_dir
        )

    assert not case_dir.exists()


#Test successful snapshot creation
def test_create_sqlite_snapshot_success(chromium_history_db, tmp_path):
    source_db = chromium_history_db
    destination_db = tmp_path / "evidence" / "History"

    original_hash = sha256_file(source_db)

    destination_db.parent.mkdir(parents=True)

    result = create_sqlite_snapshot(
        source_db,
        destination_db,
        timeout_seconds=30
    )

    assert result == destination_db
    assert destination_db.is_file()
    assert destination_db.stat().st_size > 0

    # Original database must remain unchanged.
    assert sha256_file(source_db) == original_hash

    # Snapshot must be a valid SQLite database.
    connection = sqlite3.connect(destination_db)

    integrity = connection.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0]

    connection.close()

    assert integrity == "ok"
    
    
#Test overwrite protection for snapshot creation
def test_create_sqlite_snapshot_refuses_existing_destination(
    chromium_history_db,
    tmp_path
):
    source_db = chromium_history_db
    destination_db = tmp_path / "History"

    original_content = b"Existing forensic evidence"
    destination_db.write_bytes(original_content)

    with pytest.raises(FileExistsError):
        create_sqlite_snapshot(
            source_db,
            destination_db
        )

    # Existing evidence must remain untouched.
    assert destination_db.read_bytes() == original_content
    
    
#Test corrupted database handling for snapshot creation
def test_create_sqlite_snapshot_invalid_database(tmp_path):
    source_db = tmp_path / "InvalidHistory"
    destination_db = tmp_path / "evidence" / "History"

    source_db.write_bytes(b"This is not a SQLite database")

    destination_db.parent.mkdir(parents=True)

    with pytest.raises(RuntimeError, match="SQLite backup failed"):
        create_sqlite_snapshot(
            source_db,
            destination_db,
            timeout_seconds=30
        )

    # No incomplete evidence should remain.
    assert not destination_db.exists()

    # Temporary files should be cleaned up.
    assert list(destination_db.parent.iterdir()) == []
    
    
#Test timeout handling for snapshot creation
def test_create_sqlite_snapshot_timeout(
    chromium_history_db,
    tmp_path
):
    source_db = chromium_history_db
    destination_db = tmp_path / "evidence" / "History"

    destination_db.parent.mkdir(parents=True)

    mock_process = MagicMock()
    mock_process.is_alive.side_effect = [True, False]

    mock_context = MagicMock()
    mock_context.Queue.return_value = MagicMock()
    mock_context.Process.return_value = mock_process

    with patch(
        "event_logs_browser.browsers.edge.multiprocessing.get_context",
        return_value=mock_context
    ):
        with pytest.raises(TimeoutError, match="exceeded"):
            create_sqlite_snapshot(
                source_db,
                destination_db,
                timeout_seconds=1
            )

    mock_process.start.assert_called_once()
    mock_process.join.assert_any_call(1)
    mock_process.terminate.assert_called_once()

    assert not destination_db.exists()
    assert list(destination_db.parent.iterdir()) == []
    
    
    

def test_collect_all_edge_profiles_auto_discovery(tmp_path, monkeypatch):
    """Test automatic discovery and collection of all Edge profiles."""

    # Create a simulated Edge User Data directory.
    user_data = tmp_path / "local" / "Microsoft" / "Edge" / "User Data"

    for profile_name in ["Default", "Profile 1"]:
        profile_dir = user_data / profile_name
        profile_dir.mkdir(parents=True)
        (profile_dir / "History").touch()

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))

    # Mock individual profile collection.
    def mock_collect(
        source_db,
        case_dir,
        browser_profile=None,
        direct_output=False
    ):
        return {
            "history_records": 10,
            "download_records": 2,
            "integrity_verified": True,
            "source_unchanged": True,
            "metadata": str(Path(case_dir) / "collection_metadata.json")
        }

    monkeypatch.setattr(
        "event_logs_browser.browsers.edge.collect_edge_artifacts",
        mock_collect
    )

    result = collect_all_edge_profiles(
        case_dir=str(tmp_path / "case")
    )

    assert result["profiles_discovered"] == 2
    assert result["profiles_collected"] == 2
    assert result["profiles_failed"] == 0
    assert result["total_history_records"] == 20
    assert result["total_download_records"] == 4
    assert result["all_profiles_integrity_verified"] is True

    assert [
        profile["browser_profile"] for profile in result["profiles"]
    ] == ["Default", "Profile 1"]


def test_collect_all_edge_profiles_continues_after_failure(
    tmp_path,
    monkeypatch
):
    """Test that one failed profile does not stop other profiles."""

    user_data = tmp_path / "local" / "Microsoft" / "Edge" / "User Data"

    for profile_name in ["Default", "Profile 1"]:
        profile_dir = user_data / profile_name
        profile_dir.mkdir(parents=True)
        (profile_dir / "History").touch()

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))

    def mock_collect(
        source_db,
        case_dir,
        browser_profile=None,
        direct_output=False
    ):
        if browser_profile == "Profile 1":
            raise RuntimeError("Simulated collection failure")

        return {
            "history_records": 10,
            "download_records": 2,
            "integrity_verified": True,
            "source_unchanged": True,
            "metadata": str(Path(case_dir) / "collection_metadata.json")
        }

    monkeypatch.setattr(
        "event_logs_browser.browsers.edge.collect_edge_artifacts",
        mock_collect
    )

    result = collect_all_edge_profiles(
        case_dir=str(tmp_path / "case")
    )

    assert result["profiles_discovered"] == 2
    assert result["profiles_collected"] == 1
    assert result["profiles_failed"] == 1

    assert result["profiles"][0]["browser_profile"] == "Default"
    assert result["failed_profiles"][0]["browser_profile"] == "Profile 1"
    assert "Simulated collection failure" in result["failed_profiles"][0]["error"]


#checking output structure
def test_collect_all_edge_profiles_structure(tmp_path, monkeypatch):
    """Test the output directory structure for all Edge profiles."""

    user_data = tmp_path / "local" / "Microsoft" / "Edge" / "User Data"

    for profile_name in ["Default", "Profile 1"]:
        profile_dir = user_data / profile_name
        profile_dir.mkdir(parents=True)
        (profile_dir / "History").touch()

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))

    def mock_collect(
        source_db,
        case_dir,
        browser_profile=None,
        direct_output=False
    ):
        profile_dir = Path(case_dir)

        # Simulate the files created by the collector.
        (profile_dir / "evidence").mkdir(parents=True)
        (profile_dir / "evidence" / "History").touch()
        (profile_dir / "history.json").write_text("[]", encoding="utf-8")
        (profile_dir / "downloads.json").write_text("[]", encoding="utf-8")
        (profile_dir / "collection_metadata.json").write_text(
            "{}",
            encoding="utf-8"
        )

        return {
            "history_records": 10,
            "download_records": 2,
            "integrity_verified": True,
            "source_unchanged": True,
            "metadata": str(profile_dir / "collection_metadata.json")
        }

    monkeypatch.setattr(
        "event_logs_browser.browsers.edge.collect_edge_artifacts",
        mock_collect
    )

    case_dir = tmp_path / "case"

    result = collect_all_edge_profiles(case_dir=str(case_dir))

    browser_root = (
        case_dir / "historical_artifacts" / "browser" / "edge"
    )

    profiles_root = browser_root / "profiles"

    for profile_name in ["Default", "Profile 1"]:
        profile_dir = profiles_root / profile_name

        assert (profile_dir / "evidence" / "History").is_file()
        assert (profile_dir / "history.json").is_file()
        assert (profile_dir / "downloads.json").is_file()
        assert (profile_dir / "collection_metadata.json").is_file()

    assert (browser_root / "summary.json").is_file()
    assert result["profiles_collected"] == 2
    
    
#collection after one profile fails
def test_collect_all_edge_profiles_structure_after_failure(
    tmp_path,
    monkeypatch
):
    """Verify successful profiles are saved even if another profile fails."""

    user_data = tmp_path / "local" / "Microsoft" / "Edge" / "User Data"

    for profile_name in ["Default", "Profile 1"]:
        profile_dir = user_data / profile_name
        profile_dir.mkdir(parents=True)
        (profile_dir / "History").touch()

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))

    def mock_collect(
        source_db,
        case_dir,
        browser_profile=None,
        direct_output=False
    ):
        if browser_profile == "Profile 1":
            raise RuntimeError("Simulated failure")

        profile_dir = Path(case_dir)
        (profile_dir / "evidence").mkdir(parents=True)
        (profile_dir / "evidence" / "History").touch()

        for filename in [
            "history.json",
            "downloads.json",
            "collection_metadata.json"
        ]:
            (profile_dir / filename).write_text(
                "[]",
                encoding="utf-8"
            )

        return {
            "history_records": 10,
            "download_records": 2,
            "integrity_verified": True,
            "source_unchanged": True
        }

    monkeypatch.setattr(
        "event_logs_browser.browsers.edge.collect_edge_artifacts",
        mock_collect
    )

    case_dir = tmp_path / "case"

    result = collect_all_edge_profiles(case_dir=str(case_dir))

    browser_root = (
        case_dir / "historical_artifacts" / "browser" / "edge"
    )

    successful_profile = browser_root / "profiles" / "Default"
    failed_profile = browser_root / "profiles" / "Profile 1"

    assert result["profiles_collected"] == 1
    assert result["profiles_failed"] == 1

    assert (successful_profile / "evidence" / "History").is_file()
    assert (successful_profile / "history.json").is_file()

    assert not (failed_profile / "history.json").exists()
    assert (browser_root / "summary.json").is_file()