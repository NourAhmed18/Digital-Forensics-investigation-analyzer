
import json
import re
from pathlib import Path
from datetime import datetime


def _validate_string(value, field_name):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"'{field_name}' must be a non-empty string")


def _validate_timestamp(value, field_name, nullable=False):
    if value is None and nullable:
        return

    if not isinstance(value, str):
        raise ValueError(f"'{field_name}' must be a valid ISO timestamp")

    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError(f"Invalid timestamp in '{field_name}'")


def parse_memory_acquisition(file_path):
    file_path = Path(file_path)

    with file_path.open("r", encoding="utf-8-sig") as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError("Invalid JSON structure: expected an object")

    if data.get("artifact_type") != "Physical Memory Dump":
        raise ValueError("Invalid artifact type: expected 'Physical Memory Dump'")

    string_fields = [
        "evidence_file",
        "file_name",
        "sha256",
        "operating_system",
        "acquisition_tool",
        "acquisition_method",
        "source_tool",
        "collection_tool",
    ]

    for field in string_fields:
        _validate_string(data.get(field), field)

    file_size = data.get("file_size_bytes")

    if isinstance(file_size, bool) or not isinstance(file_size, int) or file_size < 0:
        raise ValueError("'file_size_bytes' must be a non-negative integer")

    if not re.fullmatch(r"[a-fA-F0-9]{64}", data["sha256"]):
        raise ValueError("'sha256' must contain exactly 64 hexadecimal characters")

    _validate_timestamp(
        data.get("verification_timestamp_utc"),
        "verification_timestamp_utc"
    )

    _validate_timestamp(
        data.get("acquisition_timestamp_utc"),
        "acquisition_timestamp_utc",
        nullable=True
    )

    _validate_timestamp(
        data.get("file_last_modified"),
        "file_last_modified",
        nullable=True
    )

    limitations = data.get("limitations", [])

    if not isinstance(limitations, list) or not all(
        isinstance(item, str) for item in limitations
    ):
        raise ValueError("'limitations' must be a list of strings")

    parsed_memory = {
        "artifact_type": data["artifact_type"],
        "evidence_file": data["evidence_file"],
        "file_name": data["file_name"],
        "file_size_bytes": file_size,
        "sha256": data["sha256"].lower(),
        "operating_system": data["operating_system"],
        "acquisition_tool": data["acquisition_tool"],
        "acquisition_method": data["acquisition_method"],
        "source_tool": data["source_tool"],
        "collection_tool": data["collection_tool"],
        "verification_timestamp_utc": data["verification_timestamp_utc"],
        "acquisition_timestamp_utc": data.get("acquisition_timestamp_utc"),
        "file_last_modified": data.get("file_last_modified"),
        "limitations": limitations,
        "raw_record": data,
    }

    return {
        "metadata": {
            "artifact_type": data["artifact_type"],
            "source_tool": data["source_tool"],
            "collection_tool": data["collection_tool"],
            "verification_timestamp_utc": data["verification_timestamp_utc"],
        },
        "memory_acquisition": parsed_memory,
    }
