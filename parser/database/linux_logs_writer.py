import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from .db import get_connection


def calculate_sha256(file_path):
    """Calculate SHA-256 hash of an evidence file."""
    sha256 = hashlib.sha256()

    with Path(file_path).open("rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def store_linux_logs(
    parsed_data,
    source_file,
    case_id="LINUX-LOGS-TEST"
):
    """Store parsed Linux logs in the existing database schema."""

    source_path = Path(source_file)

    if not source_path.is_file():
        raise FileNotFoundError(
            f"Evidence file not found: {source_path}"
        )

    if not isinstance(parsed_data, dict):
        raise ValueError("parsed_data must be a dictionary")

    events = parsed_data.get("events")

    if not isinstance(events, list):
        raise ValueError("parsed_data must contain an events list")

    file_hash = calculate_sha256(source_path)
    file_size = source_path.stat().st_size
    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            INSERT OR IGNORE INTO "Case"
            ("caseID", "case_name", "description", "os_name", "created_at", "status")
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                case_id,
                "Linux Logs Investigation",
                "Case created for Linux log evidence",
                "Linux",
                datetime.now(timezone.utc).isoformat(
                    timespec="microseconds"
                ),
                "active"
            )
        )

        cursor.execute(
            """
            SELECT "evidenceID"
            FROM "Evidence_File"
            WHERE "caseID" = ?
              AND "sha256_hash" = ?
              AND "source_module" = ?
            """,
            (case_id, file_hash, "linux_logs_parser")
        )

        existing_evidence = cursor.fetchone()

        if existing_evidence:
            connection.commit()
            return {
                "case_id": case_id,
                "evidence_id": existing_evidence[0],
                "events_stored": 0,
                "parser_errors": len(parsed_data.get("errors", [])),
                "sha256": file_hash,
                "already_imported": True
            }

        cursor.execute(
            """
            INSERT INTO "Evidence_File"
            (
                "caseID",
                "file_name",
                "original_path",
                "stored_path",
                "file_type",
                "file_size",
                "sha256_hash",
                "source_module",
                "acquisition_tool",
                "integrity_status"
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                case_id,
                source_path.name,
                str(source_path.resolve()),
                str(source_path.resolve()),
                source_path.suffix.lstrip(".").upper() or "LINUX_LOG",
                file_size,
                file_hash,
                "linux_logs_parser",
                "DF Analyzer Linux Logs Parser",
                "hash_calculated"
            )
        )

        evidence_id = cursor.lastrowid
        events_stored = 0

        for event in events:
            if not isinstance(event, dict):
                continue

            cursor.execute(
                """
                INSERT INTO "Artifact"
                (
                    "evidenceID",
                    "artifact_type",
                    "original_timestamp",
                    "original_timezone",
                    "timestamp_utc",
                    "event_description",
                    "raw_record",
                    "parsed_at"
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evidence_id,
                    event.get("artifact_type"),
                    event.get("original_timestamp"),
                    event.get("original_timezone"),
                    event.get("timestamp_utc"),
                    event.get("event_description"),
                    json.dumps(event, ensure_ascii=False),
                    datetime.now(timezone.utc).isoformat(
                        timespec="microseconds"
                    )
                )
            )

            artifact_id = cursor.lastrowid
            linux_event = event.get("linux_system_event", {})

            if not isinstance(linux_event, dict):
                linux_event = {}

            cursor.execute(
                """
                INSERT INTO "System_Event"
                (
                    "artifactID",
                    "event_source",
                    "event_code",
                    "event_level",
                    "hostname",
                    "username",
                    "message"
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    artifact_id,
                    linux_event.get("event_source"),
                    linux_event.get("event_code"),
                    linux_event.get("event_level"),
                    linux_event.get("hostname"),
                    linux_event.get("username"),
                    linux_event.get("message")
                )
            )

            events_stored += 1

        connection.commit()

        return {
            "case_id": case_id,
            "evidence_id": evidence_id,
            "events_stored": events_stored,
            "parser_errors": len(parsed_data.get("errors", [])),
            "sha256": file_hash,
            "already_imported": False
        }

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
