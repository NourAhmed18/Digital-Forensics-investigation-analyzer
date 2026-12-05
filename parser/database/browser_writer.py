
import hashlib
import json
from pathlib import Path
from datetime import datetime, timezone

from .db import get_connection


SOURCE_MODULE = "browser_parser"


def calculate_sha256(file_path):
    """Calculate SHA256 without modifying the original evidence."""

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def export_browser_json(
    records,
    output_path,
    browser_name,
    profile_name=None,
    source_file=None,
    case_id=None
):
    """Export normalized browser records to a unified JSON file."""

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    payload = {
        "schema_version": "1.0",
        "artifact_category": "browser",
        "case_id": case_id,
        "browser_name": browser_name,
        "profile_name": profile_name,
        "source_file": Path(source_file).name if source_file else None,
        "exported_at_utc": datetime.now(timezone.utc).isoformat(),
        "total_records": len(records),
        "records": [
            {
                "browser_name": browser_name,
                "profile_name": profile_name,
                **record
            }
            for record in records
        ]
    }

    temporary_path = output_path.with_suffix(
        output_path.suffix + ".tmp"
    )

    try:
        with temporary_path.open("w", encoding="utf-8") as file:
            json.dump(
                payload,
                file,
                ensure_ascii=False,
                indent=4
            )

        temporary_path.replace(output_path)

    finally:
        if temporary_path.exists():
            temporary_path.unlink()

    return {
        "json_path": str(output_path.resolve()),
        "records_exported": len(records)
    }


def store_browser_records(
    records,
    source_file,
    browser_name,
    profile_name=None,
    case_id="BROWSER-TEST"
):
    """Store parsed browser records in the forensic database."""

    source_file = Path(source_file)

    if not source_file.is_file():
        raise FileNotFoundError(
            f"Browser evidence file not found: {source_file}"
        )

    if browser_name not in ("chrome", "edge", "firefox"):
        raise ValueError(f"Unsupported browser: {browser_name}")

    file_hash = calculate_sha256(source_file)
    file_size = source_file.stat().st_size

    connection = get_connection()

    try:
        cursor = connection.cursor()

        # Preserve an existing case.
        cursor.execute("""
            INSERT OR IGNORE INTO "Case" (
                caseID, case_name, description, hostname,
                os_name, os_version, created_at, status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            case_id,
            "Browser Forensics",
            "Case for browser artifacts",
            None,
            None,
            None,
            datetime.now(timezone.utc).isoformat(),
            "testing"
        ))

        # Prevent importing the same evidence twice.
        cursor.execute("""
            SELECT evidenceID
            FROM "Evidence_File"
            WHERE caseID = ?
              AND sha256_hash = ?
              AND source_module = ?
            LIMIT 1
        """, (
            case_id,
            file_hash,
            SOURCE_MODULE
        ))

        existing = cursor.fetchone()

        if existing:
            connection.commit()

            return {
                "case_id": case_id,
                "evidence_id": existing[0],
                "records_stored": 0,
                "sha256": file_hash,
                "already_imported": True
            }

        # Register original SQLite evidence.
        cursor.execute("""
            INSERT INTO "Evidence_File" (
                caseID, file_name, original_path, stored_path,
                file_type, file_size, sha256_hash,
                source_module, acquisition_tool,
                acquired_at, timezone, integrity_status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            case_id,
            source_file.name,
            str(source_file.resolve()),
            str(source_file.resolve()),
            "SQLite",
            file_size,
            file_hash,
            SOURCE_MODULE,
            "Browser SQLite Parser",
            None,
            None,
            "hash_calculated"
        ))

        evidence_id = cursor.lastrowid
        parsed_at = datetime.now(timezone.utc).isoformat()

        # Store normalized records.
        for record in records:

            record_type = record.get("record_type")

            if record_type not in ("visit", "download"):
                raise ValueError(
                    f"Unsupported browser record type: {record_type}"
                )

            timestamp = record.get("timestamp_utc")

            enriched_record = {
                **record,
                "browser_name": browser_name,
                "profile_name": profile_name,
                "source_file": source_file.name
            }

            event_description = (
                f"Browser {record_type}: "
                f"{record.get('url') or 'Unknown URL'}"
            )

            cursor.execute("""
                INSERT INTO "Artifact" (
                    evidenceID, artifact_type,
                    original_timestamp, original_timezone,
                    timestamp_utc, event_description,
                    raw_record, parsed_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                evidence_id,
                f"browser_{record_type}",
                record.get("original_timestamp"),
                None,
                timestamp,
                event_description,
                json.dumps(enriched_record, ensure_ascii=False),
                parsed_at
            ))

            artifact_id = cursor.lastrowid

            cursor.execute("""
                INSERT INTO "Browser_History" (
                    artifactID, browser_name, profile_name,
                    record_type, url, page_title, visit_count,
                    visited_at, download_path,
                    download_started_at, mime_type, file_size
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                artifact_id,
                browser_name,
                profile_name,
                record_type,
                record.get("url"),
                record.get("page_title"),
                record.get("visit_count"),
                timestamp if record_type == "visit" else None,
                record.get("download_path"),
                timestamp if record_type == "download" else None,
                record.get("mime_type"),
                record.get("file_size")
            ))

        connection.commit()

        return {
            "case_id": case_id,
            "evidence_id": evidence_id,
            "records_stored": len(records),
            "sha256": file_hash,
            "already_imported": False
        }

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
