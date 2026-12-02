
import json
import sqlite3

import pytest

from event_logs_browser.browsers.firefox import collect_firefox_artifacts
from event_logs_browser.common.hashing import calculate_sha256


def create_firefox_test_db(db_path):
    """Create a synthetic Firefox places.sqlite database."""
    connection = sqlite3.connect(db_path)

    connection.executescript("""
        CREATE TABLE moz_places (
            id INTEGER PRIMARY KEY,
            url TEXT,
            title TEXT,
            visit_count INTEGER,
            last_visit_date INTEGER
        );

        CREATE TABLE moz_anno_attributes (
            id INTEGER PRIMARY KEY,
            name TEXT
        );

        CREATE TABLE moz_annos (
            id INTEGER PRIMARY KEY,
            place_id INTEGER,
            anno_attribute_id INTEGER,
            content TEXT,
            dateAdded INTEGER
        );
    """)

    connection.executemany(
        """
        INSERT INTO moz_places
        (id, url, title, visit_count, last_visit_date)
        VALUES (?, ?, ?, ?, ?)
        """,
        [
            (
                1,
                "https://example.com/page?token=secret#section",
                "Example Page",
                5,
                1700000000000000
            ),
            (
                2,
                "https://example.com/download",
                "sample.pdf",
                1,
                1700000001000000
            )
        ]
    )

    connection.executemany(
        """
        INSERT INTO moz_anno_attributes (id, name)
        VALUES (?, ?)
        """,
        [
            (1, "downloads/destinationFileURI"),
            (2, "downloads/metaData")
        ]
    )

    connection.executemany(
        """
        INSERT INTO moz_annos
        (id, place_id, anno_attribute_id, content, dateAdded)
        VALUES (?, ?, ?, ?, ?)
        """,
        [
            (
                1,
                2,
                1,
                "file:///Users/test/Downloads/sample.pdf",
                1700000000000000
            ),
            (
                2,
                2,
                2,
                json.dumps({
                    "state": 1,
                    "fileSize": 1234,
                    "deleted": False,
                    "endTime": 1700000000000
                }),
                1700000001000000
            )
        ]
    )

    connection.commit()
    connection.close()


def test_collection_and_profile_separation(tmp_path):
    source_db = tmp_path / "places.sqlite"
    case_dir = tmp_path / "case"

    create_firefox_test_db(source_db)

    result = collect_firefox_artifacts(
        source_db=str(source_db),
        case_dir=str(case_dir),
        profile_name="test-profile"
    )

    output_dir = (
        case_dir
        / "historical_artifacts"
        / "browser"
        / "firefox"
        / "test-profile"
    )

    assert result["browser"] == "Mozilla Firefox"
    assert result["integrity_verified"] is True
    assert result["profile_name"] == "test-profile"
    assert result["history_records"] == 2
    assert result["download_records"] == 1

    assert (output_dir / "evidence" / "places.sqlite").is_file()
    assert (output_dir / "history.json").is_file()
    assert (output_dir / "downloads.json").is_file()
    assert (output_dir / "collection_metadata.json").is_file()

    history = json.loads(
        (output_dir / "history.json").read_text(encoding="utf-8")
    )

    downloads = json.loads(
        (output_dir / "downloads.json").read_text(encoding="utf-8")
    )

    assert len(history) == 2
    assert len(downloads) == 1

    # Newest visit comes first
    assert history[0]["url"] == "https://example.com/download"
    assert history[0]["browser_profile"] == "test-profile"

    # The query parameters and fragment must be removed
    assert history[1]["url"] == "https://example.com/page"
    assert "token" not in history[1]["url"]
    assert history[1]["browser_profile"] == "test-profile"

    assert downloads[0]["destination"] == (
        "file:///Users/test/Downloads/sample.pdf"
    )
    assert downloads[0]["file_size"] == 1234
    assert downloads[0]["browser_profile"] == "test-profile"

def test_original_evidence_unchanged(tmp_path):
    source_db = tmp_path / "places.sqlite"
    case_dir = tmp_path / "case"

    create_firefox_test_db(source_db)

    original_hash = calculate_sha256(str(source_db))

    collect_firefox_artifacts(
        source_db=str(source_db),
        case_dir=str(case_dir),
        profile_name="integrity-test"
    )

    final_hash = calculate_sha256(str(source_db))

    assert original_hash == final_hash


def test_legacy_output_without_profile_name(tmp_path):
    source_db = tmp_path / "places.sqlite"
    case_dir = tmp_path / "case"

    create_firefox_test_db(source_db)

    result = collect_firefox_artifacts(
        source_db=str(source_db),
        case_dir=str(case_dir)
    )

    output_dir = (
        case_dir
        / "historical_artifacts"
        / "browser"
        / "firefox"
    )

    assert result["profile_name"] is None
    assert (output_dir / "evidence" / "places.sqlite").is_file()
    assert (output_dir / "history.json").is_file()
    assert (output_dir / "downloads.json").is_file()


@pytest.mark.parametrize(
    "profile_name",
    ["", ".", "..", "../outside", "folder/profile"]
)
def test_invalid_profile_names(tmp_path, profile_name):
    source_db = tmp_path / "places.sqlite"
    create_firefox_test_db(source_db)

    with pytest.raises(ValueError, match="Invalid Firefox profile name"):
        collect_firefox_artifacts(
            source_db=str(source_db),
            case_dir=str(tmp_path / "case"),
            profile_name=profile_name
        )


def test_missing_database(tmp_path):
    missing_db = tmp_path / "missing_places.sqlite"

    with pytest.raises(FileNotFoundError):
        collect_firefox_artifacts(
            source_db=str(missing_db),
            case_dir=str(tmp_path / "case")
        )
