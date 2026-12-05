"""Parse the browser SQLite snapshots (Chrome/Edge `History`, Firefox `places.sqlite`).

The database is opened with ``immutable=1``: SQLite then creates no -wal/-shm files
next to the evidence and cannot modify it.
"""

import json
import sqlite3
from pathlib import Path

from parser.timeutils import unix_ms_to_utc, unix_us_to_utc, webkit_to_utc

MAX_ROWS = 100000


def open_evidence_database(path):
    connection = sqlite3.connect(f"{Path(path).resolve().as_uri()}?mode=ro&immutable=1", uri=True)
    connection.row_factory = sqlite3.Row
    return connection


def _columns(connection, table):
    return {row[1] for row in connection.execute(f'PRAGMA table_info("{table}")')}


def _record(record_type, url, title=None, visit_count=None, original=None, utc=None,
            download_path=None, mime_type=None, file_size=None):
    return {
        "record_type": record_type, "url": url, "page_title": title, "visit_count": visit_count,
        "original_timestamp": None if original is None else str(original), "timestamp_utc": utc,
        "download_path": download_path, "mime_type": mime_type, "file_size": file_size,
    }


def parse_chromium(path):
    """Visits (one record per visit when the visits table exists) and downloads."""
    connection = open_evidence_database(path)
    try:
        records = []
        if {"url", "visit_time"} <= _columns(connection, "visits"):
            query = ("SELECT u.url, u.title, u.visit_count, v.visit_time AS t FROM visits v "
                     "JOIN urls u ON u.id = v.url ORDER BY v.visit_time LIMIT ?")
        else:
            query = ("SELECT url, title, visit_count, last_visit_time AS t FROM urls "
                     "ORDER BY last_visit_time LIMIT ?")
        for row in connection.execute(query, (MAX_ROWS,)):
            records.append(_record("visit", row["url"], row["title"], row["visit_count"],
                                   row["t"], webkit_to_utc(row["t"])))

        columns = _columns(connection, "downloads")
        if columns:
            chains = {}
            if _columns(connection, "downloads_url_chains"):
                for row in connection.execute(
                        "SELECT id, url FROM downloads_url_chains ORDER BY id, chain_index"):
                    chains[row["id"]] = row["url"]  # last entry = final URL
            for row in connection.execute("SELECT * FROM downloads LIMIT ?", (MAX_ROWS,)):
                item = dict(row)
                records.append(_record(
                    "download", chains.get(item.get("id")),
                    original=item.get("start_time"), utc=webkit_to_utc(item.get("start_time")),
                    download_path=item.get("target_path") or item.get("current_path"),
                    mime_type=item.get("mime_type"),
                    file_size=item.get("total_bytes") or item.get("received_bytes")))
        return records
    finally:
        connection.close()


def parse_firefox(path):
    connection = open_evidence_database(path)
    try:
        records = []
        if {"place_id", "visit_date"} <= _columns(connection, "moz_historyvisits"):
            query = ("SELECT p.url, p.title, p.visit_count, v.visit_date AS t FROM moz_historyvisits v "
                     "JOIN moz_places p ON p.id = v.place_id ORDER BY v.visit_date LIMIT ?")
        else:
            query = ("SELECT url, title, visit_count, last_visit_date AS t FROM moz_places "
                     "WHERE last_visit_date IS NOT NULL ORDER BY last_visit_date LIMIT ?")
        for row in connection.execute(query, (MAX_ROWS,)):
            records.append(_record("visit", row["url"], row["title"], row["visit_count"],
                                   row["t"], unix_us_to_utc(row["t"])))

        if _columns(connection, "moz_annos") and _columns(connection, "moz_anno_attributes"):
            downloads = {}
            for row in connection.execute(
                    "SELECT an.place_id, p.url, a.name, an.content, an.dateAdded FROM moz_annos an "
                    "JOIN moz_anno_attributes a ON a.id = an.anno_attribute_id "
                    "LEFT JOIN moz_places p ON p.id = an.place_id "
                    "WHERE a.name LIKE 'downloads/%' LIMIT ?", (MAX_ROWS,)):
                item = downloads.setdefault(row["place_id"], {"url": row["url"], "added": row["dateAdded"]})
                if row["name"] == "downloads/destinationFileURI":
                    item["path"] = row["content"]
                elif row["name"] == "downloads/metaData":
                    try:
                        meta = json.loads(row["content"])
                        item["size"], item["end"] = meta.get("fileSize"), meta.get("endTime")
                    except (TypeError, ValueError, AttributeError):
                        pass
            for item in downloads.values():
                utc = unix_us_to_utc(item["added"]) or unix_ms_to_utc(item.get("end"))
                records.append(_record("download", item["url"], original=item["added"], utc=utc,
                                       download_path=item.get("path"), file_size=item.get("size")))
        return records
    finally:
        connection.close()


def identify_snapshot(relative_path):
    """('chrome'|'edge'|'firefox', profile) for a browser database in a case, else None."""
    parts = Path(relative_path).parts
    name = parts[-1]
    if "historical_artifacts" not in parts or name not in ("History", "places.sqlite"):
        return None
    lowered = [part.lower() for part in parts[:-1]]
    if name == "places.sqlite":
        browser = "firefox"
    elif any("edge" in part for part in lowered):
        browser = "edge"
    else:
        browser = "chrome"
    # layout: .../browser/<browser>/<profile>/evidence/<database>
    profile = None
    if len(parts) >= 3 and parts[-2] == "evidence" and parts[-3].lower() not in (browser, "browser"):
        profile = parts[-3]
    return browser, profile
