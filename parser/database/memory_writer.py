import json
import hashlib
from pathlib import Path
from datetime import datetime, timezone

from .db import get_connection


def store_memory_acquisition(
    parsed_data,
    source_file,
    case_id="MEMORY-ACQUISITION-TEST"
):
    """Store memory acquisition metadata in SQLite."""

    source_file = Path(source_file)
    memory = parsed_data["memory_acquisition"]

    if not source_file.is_file():
        raise FileNotFoundError(
            f"Source JSON file not found: {source_file}"
        )

    # Calculate integrity information for the JSON metadata file.
    file_size = source_file.stat().st_size
    sha256 = hashlib.sha256()

    with source_file.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            sha256.update(chunk)

    metadata_hash = sha256.hexdigest()

    connection = get_connection()

    try:
        cursor = connection.cursor()

        existing_case = cursor.execute(
            'SELECT caseID FROM "Case" WHERE caseID = ?',
            (case_id,)
        ).fetchone()

        if existing_case:
            raise ValueError(
                f"Case '{case_id}' already exists. "
                "Choose a new case_id."
            )

        cursor.execute("""
            INSERT INTO "Case" (
                caseID, case_name, description, hostname,
                os_name, os_version, created_at, status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            case_id,
            "Memory Acquisition",
            "Case for physical memory acquisition metadata",
            None,
            memory.get("operating_system"),
            None,
            datetime.now(timezone.utc).isoformat(),
            "created"
        ))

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
            "JSON",
            file_size,
            metadata_hash,
            "memory_parser",
            memory.get("collection_tool"),
            memory.get("verification_timestamp_utc"),
            "UTC",
            "verified"
        ))

        evidence_id = cursor.lastrowid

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
            "memory_acquisition",
            memory.get("verification_timestamp_utc"),
            "UTC",
            memory.get("verification_timestamp_utc"),
            f"Memory dump verification: {memory.get('file_name')}",
            json.dumps(memory, ensure_ascii=False),
            datetime.now(timezone.utc).isoformat()
        ))

        artifact_id = cursor.lastrowid

        connection.commit()

        return {
            "case_id": case_id,
            "evidence_id": evidence_id,
            "artifact_id": artifact_id,
            "memory_records_stored": 1
        }

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()