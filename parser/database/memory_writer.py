
import json
import hashlib
from pathlib import Path
from datetime import datetime, timezone

from .db import get_connection


def calculate_sha256(file_path):
    """Calculate SHA256 hash of the source evidence file."""

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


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

    file_size = source_file.stat().st_size
    metadata_hash = calculate_sha256(source_file)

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
            "Memory Acquisition",
            "Case for physical memory acquisition metadata",
            None,
            memory.get("operating_system"),
            None,
            datetime.now(timezone.utc).isoformat(),
            "created"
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
            metadata_hash,
            "memory_parser"
        ))

        existing_evidence = cursor.fetchone()

        if existing_evidence:
            connection.commit()

            return {
                "case_id": case_id,
                "evidence_id": existing_evidence[0],
                "artifact_id": None,
                "memory_records_stored": 0,
                "sha256": metadata_hash,
                "already_imported": True
            }

        # Register source evidence file.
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
            "hash_calculated"
        ))

        evidence_id = cursor.lastrowid

        # Store memory acquisition artifact.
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
            "memory_records_stored": 1,
            "sha256": metadata_hash,
            "already_imported": False
        }

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
