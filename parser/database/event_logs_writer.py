
import json
import hashlib
from pathlib import Path
from datetime import datetime, timezone

from .db import get_connection


def calculate_sha256(file_path):
    """Calculate SHA256 hash of the source evidence file."""

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def store_event_logs(
    parsed_data,
    source_file,
    case_id="EVENT-LOGS-TEST"
):
    """Store parsed Windows Event Logs in SQLite."""

    source_file = Path(source_file)
    metadata = parsed_data["metadata"]
    events = parsed_data["events"]

    if not source_file.is_file():
        raise FileNotFoundError(
            f"Source EVTX file not found: {source_file}"
        )

    file_hash = calculate_sha256(source_file)
    file_size = source_file.stat().st_size

    connection = get_connection()

    try:
        cursor = connection.cursor()

        # Create case only if it does not already exist.
        cursor.execute("""
            INSERT OR IGNORE INTO "Case" (
                caseID, case_name, description, hostname,
                os_name, os_version, created_at, status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            case_id,
            "Windows Event Logs",
            "Case for Windows Event Logs parsing",
            None,
            "Windows",
            None,
            datetime.now(timezone.utc).isoformat(),
            "testing"
        ))

        # Check whether this evidence was already imported.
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
            "event_logs_parser"
        ))

        existing_evidence = cursor.fetchone()

        if existing_evidence:
            connection.commit()

            return {
                "case_id": case_id,
                "evidence_id": existing_evidence[0],
                "events_stored": 0,
                "parser_errors": metadata.get("total_errors", 0),
                "sha256": file_hash,
                "already_imported": True
            }

        # Register source EVTX evidence.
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
            "EVTX",
            file_size,
            file_hash,
            "event_logs_parser",
            "Windows Event Log (EVTX)",
            None,
            None,
            "hash_calculated"
        ))

        evidence_id = cursor.lastrowid

        # Store each Windows Event as Artifact + System_Event.
        for event in events:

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
                event.get("artifact_type"),
                event.get("original_timestamp"),
                event.get("original_timezone"),
                event.get("timestamp_utc"),
                event.get("event_description"),
                json.dumps(
                    event.get("raw_record"),
                    ensure_ascii=False
                ),
                datetime.now(timezone.utc).isoformat()
            ))

            artifact_id = cursor.lastrowid

            system_event = event.get("system_event", {})

            cursor.execute("""
                INSERT INTO "System_Event" (
                    artifactID, event_source,
                    event_code, event_level,
                    hostname, username, message
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                artifact_id,
                system_event.get("event_source"),
                system_event.get("event_code"),
                system_event.get("event_level"),
                system_event.get("hostname"),
                system_event.get("username"),
                system_event.get("message")
            ))

        connection.commit()

        return {
            "case_id": case_id,
            "evidence_id": evidence_id,
            "events_stored": len(events),
            "parser_errors": metadata.get("total_errors", 0),
            "sha256": file_hash,
            "already_imported": False
        }

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
