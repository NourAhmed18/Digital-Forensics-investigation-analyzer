import json
import sqlite3
import tempfile
from pathlib import Path

from event_logs_browser.browsers.edge import collect_edge_artifacts
from event_logs_browser.common.hashing import calculate_sha256


EDGE_DB = (
    Path.home()
    / "AppData"
    / "Local"
    / "Microsoft"
    / "Edge"
    / "User Data"
    / "Default"
    / "History"
)


def test_edge_collection():

    assert EDGE_DB.is_file(), "Edge History database is missing."

    original_hash_before = calculate_sha256(str(EDGE_DB))

    with tempfile.TemporaryDirectory() as temp_dir:

        result = collect_edge_artifacts(
            source_db=str(EDGE_DB),
            case_dir=temp_dir,
            browser_profile="Default",
        )

        output_dir = (
            Path(temp_dir)
            / "historical_artifacts"
            / "browser"
            / "edge"
        )

        evidence_copy = output_dir / "evidence" / "History"
        history_path = output_dir / "history.json"
        downloads_path = output_dir / "downloads.json"
        metadata_path = output_dir / "collection_metadata.json"

        assert evidence_copy.is_file()
        assert history_path.is_file()
        assert downloads_path.is_file()
        assert metadata_path.is_file()

        history = json.loads(history_path.read_text(encoding="utf-8"))
        downloads = json.loads(downloads_path.read_text(encoding="utf-8"))
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))

        assert result["browser"] == "Microsoft Edge"
        assert result["browser_profile"] == "Default"
        assert result["integrity_verified"] is True

        assert len(history) == result["history_records"]
        assert len(downloads) == result["download_records"]

        assert metadata["browser"] == "Microsoft Edge"
        assert metadata["browser_profile"] == "Default"
        assert metadata["integrity_verified"] is True

        snapshot_hash = calculate_sha256(str(evidence_copy))
        assert snapshot_hash == result["artifacts"]["History"]["sha256"]

        connection = sqlite3.connect(
            f"{evidence_copy.resolve().as_uri()}?mode=ro",
            uri=True,
        )

        try:
            integrity = connection.execute(
                "PRAGMA integrity_check"
            ).fetchone()[0]
        finally:
            connection.close()

        assert integrity == "ok"

        original_hash_after = calculate_sha256(str(EDGE_DB))
        assert original_hash_before == original_hash_after, (
            "Original Edge database was modified!"
        )

        print("[PASS] Edge SQLite snapshot created")
        print("[PASS] History JSON created")
        print("[PASS] Downloads JSON created")
        print("[PASS] Collection metadata created")
        print("[PASS] Snapshot SHA-256 verified")
        print("[PASS] SQLite integrity check passed")
        print("[PASS] Original database remained unchanged")

        print(f"\nHistory records: {len(history)}")
        print(f"Download records: {len(downloads)}")


if __name__ == "__main__":
    test_edge_collection()
    print("\nAll Edge collection tests passed!")
