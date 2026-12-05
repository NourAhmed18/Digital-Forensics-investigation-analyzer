
import json
import sqlite3

import pytest
from event_logs_browser.browsers.firefox import (
    collect_firefox_artifacts,
    collect_all_firefox_profiles,
    _discover_firefox_profiles_dir
)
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



def test_collect_all_firefox_profiles(tmp_path):
    profiles_root = tmp_path / "firefox_profiles"
    case_dir = tmp_path / "case"

    profile_names = ["Default", "Profile 1"]

    for profile_name in profile_names:
        profile_dir = profiles_root / profile_name
        profile_dir.mkdir(parents=True)

        create_firefox_test_db(profile_dir / "places.sqlite")

    result = collect_all_firefox_profiles(
        firefox_profiles_dir=str(profiles_root),
        case_dir=str(case_dir)
    )

    assert result["profiles_discovered"] == 2
    assert result["profiles_collected"] == 2
    assert result["profiles_failed"] == 0
    assert result["total_history_records"] == 4
    assert result["total_download_records"] == 2
    assert result["integrity_verified"] is True

    assert (case_dir / "historical_artifacts" / "browser" / "firefox" / "summary.json").is_file()

    for profile_name in profile_names:
        profile_output = (
            case_dir
            / "historical_artifacts"
            / "browser"
            / "firefox"
            / "profiles"
            / profile_name
        )

        assert (profile_output / "evidence" / "places.sqlite").is_file()
        assert (profile_output / "collection_metadata.json").is_file()


def test_collect_all_firefox_profiles_skips_invalid_profile(tmp_path):
    profiles_root = tmp_path / "firefox_profiles"
    case_dir = tmp_path / "case"

    valid_profile = profiles_root / "ValidProfile"
    valid_profile.mkdir(parents=True)
    create_firefox_test_db(valid_profile / "places.sqlite")

    invalid_profile = profiles_root / "InvalidProfile"
    invalid_profile.mkdir(parents=True)

    # Invalid SQLite database
    (invalid_profile / "places.sqlite").write_text(
        "This is not a valid SQLite database",
        encoding="utf-8"
    )

    result = collect_all_firefox_profiles(
        firefox_profiles_dir=str(profiles_root),
        case_dir=str(case_dir)
    )

    assert result["profiles_discovered"] == 2
    assert result["profiles_collected"] == 1
    assert result["profiles_failed"] == 1
    assert result["integrity_verified"] is False

    assert result["profiles"][0]["browser_profile"] == "ValidProfile"
    assert result["failed_profiles"][0]["browser_profile"] == "InvalidProfile"

    assert (case_dir / "historical_artifacts" / "browser" / "firefox" / "summary.json").is_file()


def test_collect_all_firefox_profiles_no_profiles(tmp_path):
    profiles_root = tmp_path / "empty_profiles"
    profiles_root.mkdir()

    with pytest.raises(FileNotFoundError, match="No Firefox profiles"):
        collect_all_firefox_profiles(
            firefox_profiles_dir=str(profiles_root),
            case_dir=str(tmp_path / "case")
        )


def test_collect_all_firefox_profiles_missing_directory(tmp_path):
    missing_root = tmp_path / "missing_profiles"

    with pytest.raises(NotADirectoryError):
        collect_all_firefox_profiles(
            firefox_profiles_dir=str(missing_root),
            case_dir=str(tmp_path / "case")
        )


def test_discover_firefox_profiles_dir_windows(monkeypatch):
    monkeypatch.setattr(
        "event_logs_browser.browsers.firefox.os.name",
        "nt"
    )

    monkeypatch.setenv(
        "APPDATA",
        r"C:\Users\Example\AppData\Roaming"
    )

    result = _discover_firefox_profiles_dir()

    assert str(result) == (
        r"C:\Users\Example\AppData\Roaming\Mozilla\Firefox\Profiles"
    )


def test_discover_firefox_profiles_dir_linux(monkeypatch, tmp_path):
    monkeypatch.setattr(
        "event_logs_browser.browsers.firefox.os.name",
        "posix"
    )

    monkeypatch.setattr(
        "event_logs_browser.browsers.firefox.Path.home",
        lambda: tmp_path
    )

    firefox_root = tmp_path / ".mozilla" / "firefox"
    firefox_root.mkdir(parents=True)

    result = _discover_firefox_profiles_dir()

    assert result == firefox_root





def test_collect_all_firefox_profiles_structure(tmp_path):
    profiles_root = tmp_path / "firefox_profiles"
    case_dir = tmp_path / "case"

    profile_names = ["Default", "Profile 1"]

    for profile_name in profile_names:
        profile_dir = profiles_root / profile_name
        profile_dir.mkdir(parents=True)
        create_firefox_test_db(profile_dir / "places.sqlite")

    result = collect_all_firefox_profiles(
        firefox_profiles_dir=str(profiles_root),
        case_dir=str(case_dir)
    )

    browser_root = (
        case_dir / "historical_artifacts" / "browser" / "firefox"
    )

    assert result["profiles_collected"] == 2
    assert result["profiles_failed"] == 0

    assert (browser_root / "summary.json").is_file()

    for profile_name in profile_names:
        profile_output = (
            browser_root / "profiles" / profile_name
        )

        assert (profile_output / "evidence" / "places.sqlite").is_file()
        assert (profile_output / "history.json").is_file()
        assert (profile_output / "downloads.json").is_file()
        assert (profile_output / "collection_metadata.json").is_file()



def test_collect_all_firefox_profiles_structure_after_failure(
    tmp_path,
    monkeypatch
):
    profiles_root = tmp_path / "firefox_profiles"
    case_dir = tmp_path / "case"

    profile_names = ["Default", "Profile 1"]

    for profile_name in profile_names:
        profile_dir = profiles_root / profile_name
        profile_dir.mkdir(parents=True)
        create_firefox_test_db(profile_dir / "places.sqlite")

    original_collect = collect_firefox_artifacts

    def mock_collect(
        source_db,
        case_dir,
        profile_name=None,
        user_name=None,
        user_sid=None,
        direct_output=False
    ):
        if profile_name == "Profile 1":
            raise RuntimeError("Simulated collection failure")

        return original_collect(
            source_db,
            case_dir,
            profile_name=profile_name,
            user_name=user_name,
            user_sid=user_sid,
            direct_output=direct_output
        )

    monkeypatch.setattr(
        "event_logs_browser.browsers.firefox.collect_firefox_artifacts",
        mock_collect
    )

    result = collect_all_firefox_profiles(
        firefox_profiles_dir=str(profiles_root),
        case_dir=str(case_dir)
    )

    browser_root = (
        case_dir / "historical_artifacts" / "browser" / "firefox"
    )

    successful_profile = browser_root / "profiles" / "Default"
    failed_profile = browser_root / "profiles" / "Profile 1"

    assert result["profiles_collected"] == 1
    assert result["profiles_failed"] == 1
    assert result["integrity_verified"] is False

    assert (successful_profile / "evidence" / "places.sqlite").is_file()
    assert (successful_profile / "history.json").is_file()

    assert not (failed_profile / "history.json").exists()

    assert (browser_root / "summary.json").is_file()

    assert result["failed_profiles"][0]["browser_profile"] == "Profile 1"
