
import sys
import sqlite3
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from parser.artifacts.browser import (
    parse_chromium,
    parse_firefox,
    identify_snapshot,
)


@pytest.fixture
def chrome_db(tmp_path):
    path = tmp_path / "History"

    connection = sqlite3.connect(path)

    connection.executescript("""
        CREATE TABLE urls (
            id INTEGER PRIMARY KEY,
            url TEXT,
            title TEXT,
            visit_count INTEGER,
            last_visit_time INTEGER
        );

        CREATE TABLE visits (
            id INTEGER PRIMARY KEY,
            url INTEGER,
            visit_time INTEGER
        );

        CREATE TABLE downloads (
            id INTEGER PRIMARY KEY,
            start_time INTEGER,
            target_path TEXT,
            current_path TEXT,
            mime_type TEXT,
            total_bytes INTEGER,
            received_bytes INTEGER
        );

        CREATE TABLE downloads_url_chains (
            id INTEGER,
            chain_index INTEGER,
            url TEXT
        );

        INSERT INTO urls VALUES (
            1, 'https://example.com', 'Example', 5, 13400000000000000
        );

        INSERT INTO visits VALUES (
            1, 1, 13400000000000000
        );

        INSERT INTO downloads VALUES (
            1, 13400000000000001,
            'C:/Downloads/file.pdf',
            NULL,
            'application/pdf',
            2048,
            2048
        );

        INSERT INTO downloads_url_chains VALUES (
            1, 0, 'https://example.com/file.pdf'
        );
    """)

    connection.commit()
    connection.close()

    return path


@pytest.fixture
def firefox_db(tmp_path):
    path = tmp_path / "places.sqlite"

    connection = sqlite3.connect(path)

    connection.executescript("""
        CREATE TABLE moz_places (
            id INTEGER PRIMARY KEY,
            url TEXT,
            title TEXT,
            visit_count INTEGER,
            last_visit_date INTEGER
        );

        CREATE TABLE moz_historyvisits (
            id INTEGER PRIMARY KEY,
            place_id INTEGER,
            visit_date INTEGER
        );

        CREATE TABLE moz_annos (
            id INTEGER PRIMARY KEY,
            place_id INTEGER,
            anno_attribute_id INTEGER,
            content TEXT,
            dateAdded INTEGER
        );

        CREATE TABLE moz_anno_attributes (
            id INTEGER PRIMARY KEY,
            name TEXT
        );

        INSERT INTO moz_places VALUES (
            1, 'https://mozilla.org', 'Mozilla', 3, 1764662400000000
        );

        INSERT INTO moz_historyvisits VALUES (
            1, 1, 1764662400000000
        );

        INSERT INTO moz_anno_attributes VALUES (
            1, 'downloads/destinationFileURI'
        );

        INSERT INTO moz_anno_attributes VALUES (
            2, 'downloads/metaData'
        );

        INSERT INTO moz_annos VALUES (
            1, 1, 1, 'C:/Downloads/firefox.pdf', 1764662400000000
        );

        INSERT INTO moz_annos VALUES (
            2, 1, 2,
            '{"fileSize":4096,"endTime":1764662500000}',
            1764662400000000
        );
    """)

    connection.commit()
    connection.close()

    return path


def test_parse_chromium_history(chrome_db):
    records = parse_chromium(chrome_db)

    visits = [
        record for record in records
        if record["record_type"] == "visit"
    ]

    assert len(visits) == 1
    assert visits[0]["url"] == "https://example.com"
    assert visits[0]["page_title"] == "Example"
    assert visits[0]["visit_count"] == 5
    assert visits[0]["timestamp_utc"].endswith("+00:00")


def test_parse_chromium_downloads(chrome_db):
    records = parse_chromium(chrome_db)

    downloads = [
        record for record in records
        if record["record_type"] == "download"
    ]

    assert len(downloads) == 1
    assert downloads[0]["url"] == "https://example.com/file.pdf"
    assert downloads[0]["download_path"] == "C:/Downloads/file.pdf"
    assert downloads[0]["mime_type"] == "application/pdf"
    assert downloads[0]["file_size"] == 2048


def test_parse_firefox_history(firefox_db):
    records = parse_firefox(firefox_db)

    visits = [
        record for record in records
        if record["record_type"] == "visit"
    ]

    assert len(visits) == 1
    assert visits[0]["url"] == "https://mozilla.org"
    assert visits[0]["page_title"] == "Mozilla"
    assert visits[0]["visit_count"] == 3
    assert visits[0]["timestamp_utc"].endswith("+00:00")


def test_parse_firefox_downloads(firefox_db):
    records = parse_firefox(firefox_db)

    downloads = [
        record for record in records
        if record["record_type"] == "download"
    ]

    assert len(downloads) == 1
    assert downloads[0]["download_path"] == "C:/Downloads/firefox.pdf"
    assert downloads[0]["file_size"] == 4096


def test_chromium_uses_read_only_immutable_database(chrome_db):
    before = chrome_db.read_bytes()

    parse_chromium(chrome_db)

    after = chrome_db.read_bytes()

    assert before == after
    assert not Path(str(chrome_db) + "-wal").exists()
    assert not Path(str(chrome_db) + "-shm").exists()


def test_firefox_uses_read_only_immutable_database(firefox_db):
    before = firefox_db.read_bytes()

    parse_firefox(firefox_db)

    after = firefox_db.read_bytes()

    assert before == after
    assert not Path(str(firefox_db) + "-wal").exists()
    assert not Path(str(firefox_db) + "-shm").exists()


def test_invalid_chromium_database(tmp_path):
    invalid_db = tmp_path / "History"
    invalid_db.write_text("not a sqlite database", encoding="utf-8")

    with pytest.raises(sqlite3.DatabaseError):
        parse_chromium(invalid_db)


def test_invalid_firefox_database(tmp_path):
    invalid_db = tmp_path / "places.sqlite"
    invalid_db.write_text("not a sqlite database", encoding="utf-8")

    with pytest.raises(sqlite3.DatabaseError):
        parse_firefox(invalid_db)


@pytest.mark.parametrize(
    "path, expected",
    [
        (
            "historical_artifacts/browser/chrome/Default/evidence/History",
            ("chrome", "Default"),
        ),
        (
            "historical_artifacts/browser/edge/Default/evidence/History",
            ("edge", "Default"),
        ),
        (
            "historical_artifacts/browser/firefox/profile/evidence/places.sqlite",
            ("firefox", "profile"),
        ),
    ],
)
def test_identify_snapshot(path, expected):
    assert identify_snapshot(path) == expected


def test_identify_snapshot_invalid_path():
    assert identify_snapshot("some_folder/History") is None
