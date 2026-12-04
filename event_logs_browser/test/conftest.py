#Created a temporary SQLite DB named "History" for testing purposes. This database simulates a Chromium browser history and downloads
# database, containing one browsing history record and one downloaded file record. The fixture returns the path to the temporary database
# file, which can be used in tests without affecting the user's real Chrome or Edge profile.




import sqlite3
import pytest


@pytest.fixture
def chromium_history_db(tmp_path):
    """
    Create a temporary Chromium History database for testing.

    The database contains:
    - One browsing history record.
    - One downloaded file record.

    It is synthetic test data, so the tests never need to access
    or modify the user's real Chrome or Edge profile.
    """

    db_path = tmp_path / "History"

    connection = sqlite3.connect(db_path)

    connection.execute("""
        CREATE TABLE urls (
            id INTEGER PRIMARY KEY,
            url TEXT,
            title TEXT,
            visit_count INTEGER,
            typed_count INTEGER,
            last_visit_time INTEGER,
            hidden INTEGER
        )
    """)

    connection.execute("""
        CREATE TABLE downloads (
            id INTEGER PRIMARY KEY,
            guid TEXT,
            current_path TEXT,
            target_path TEXT,
            start_time INTEGER,
            received_bytes INTEGER,
            total_bytes INTEGER,
            state INTEGER,
            danger_type INTEGER,
            interrupt_reason INTEGER,
            end_time INTEGER,
            opened INTEGER,
            last_access_time INTEGER,
            transient INTEGER,
            referrer TEXT,
            site_url TEXT,
            tab_url TEXT,
            tab_referrer_url TEXT,
            http_method TEXT,
            by_ext_id TEXT,
            by_ext_name TEXT,
            etag TEXT,
            last_modified TEXT,
            mime_type TEXT,
            original_mime_type TEXT
        )
    """)

    connection.execute("""
        INSERT INTO urls (
            id, url, title, visit_count, typed_count,
            last_visit_time, hidden
        )
        VALUES (
            1, 'https://example.com', 'Example Website',
            3, 1, 13300000000000000, 0
        )
    """)

    connection.execute("""
        INSERT INTO downloads (
            id, guid, current_path, target_path,
            start_time, received_bytes, total_bytes,
            state, danger_type, interrupt_reason,
            end_time, opened, last_access_time, transient,
            referrer, site_url, tab_url, tab_referrer_url,
            http_method, by_ext_id, by_ext_name,
            etag, last_modified, mime_type, original_mime_type
        )
        VALUES (
            1, 'test-guid', 'C:/Downloads/test.pdf',
            'C:/Downloads/test.pdf',
            13300000000000000, 1024, 1024,
            1, 0, 0, 13300000000000010, 0,
            13300000000000010, 0,
            '', 'https://example.com', 'https://example.com',
            '', 'GET', '', '', '', '',
            'application/pdf', 'application/pdf'
        )
    """)

    connection.commit()
    connection.close()

    return db_path
