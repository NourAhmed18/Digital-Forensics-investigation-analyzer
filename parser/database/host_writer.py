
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


def store_host_info(
    parsed_data,
    source_file,
    case_id="HOST-INFO-TEST"
):
    """Store parsed host information in SQLite."""

    source_file = Path(source_file)

    metadata = parsed_data["metadata"]
    host = parsed_data["host_info"]

    if not source_file.is_file():
        raise FileNotFoundError(
            f"Source JSON file not found: {source_file}"
        )

    operating_system = host["operating_system"]
    privilege = host["privilege"]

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
            "Host Information",
            "Case for host information collection",
            host.get("hostname"),
            operating_system.get("system"),
            operating_system.get("release"),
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
            file_hash,
            "host_parser"
        ))

        existing_evidence = cursor.fetchone()

        if existing_evidence:
            connection.commit()

            return {
                "case_id": case_id,
                "evidence_id": existing_evidence[0],
                "artifact_id": None,
                "host_records_stored": 0,
                "sha256": file_hash,
                "already_imported": True
            }

        # Register the source evidence file.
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
            file_hash,
            "host_parser",
            metadata.get("source_tool"),
            host.get("collected_at_utc"),
            "UTC",
            "hash_calculated"
        ))

        evidence_id = cursor.lastrowid

        # Store the original host information.
        raw_record = host.get("raw_record", host)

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
            "host_info",
            host.get("collected_at_utc"),
            "UTC",
            host.get("collected_at_utc"),
            f"Host information collected: {host.get('hostname')}",
            json.dumps(raw_record, ensure_ascii=False),
            datetime.now(timezone.utc).isoformat()
        ))

        artifact_id = cursor.lastrowid

        # Store structured collector metadata.
        privilege_level = (
            "Privileged"
            if privilege.get("is_privileged")
            else "Unprivileged"
        )

        cursor.execute("""
            INSERT INTO "Collector_Metadata" (
                artifactID, collector_version,
                schema_version, hostname, os_name,
                os_version, username, privilege_level,
                check_method, collection_start,
                collection_end, collected_at_utc,
                collector_status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            artifact_id,
            None,
            host.get("schema_version"),
            host.get("hostname"),
            operating_system.get("system"),
            operating_system.get("version"),
            host.get("username"),
            privilege_level,
            privilege.get("check_method"),
            None,
            None,
            host.get("collected_at_utc"),
            "completed"
        ))

        connection.commit()

        return {
            "case_id": case_id,
            "evidence_id": evidence_id,
            "artifact_id": artifact_id,
            "host_records_stored": 1,
            "sha256": file_hash,
            "already_imported": False
        }

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
