
"""Verify and document an existing physical memory dump.

This module does not acquire memory. It verifies an existing dump,
calculates its SHA-256 hash, and writes acquisition metadata.
"""

import hashlib
import json
import platform
from datetime import datetime, timezone
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent

MEMORY_FILE = (
    PROJECT_ROOT / "evidence" / "memory" / "memdump.mem"
)

OUTPUT_FILE = (
    PROJECT_ROOT / "output" / "memory_acquisition.json"
)


def calculate_sha256(file_path):
    """Calculate the SHA-256 hash of a file in 1 MB chunks."""

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def collect_memory_metadata(memory_file=MEMORY_FILE):
    """Verify and document an existing memory dump."""

    memory_file = Path(memory_file)

    if not memory_file.is_file():
        raise FileNotFoundError(
            f"Memory dump not found: {memory_file}"
        )

    file_info = memory_file.stat()
    file_hash = calculate_sha256(memory_file)

    metadata = {
        "artifact_type": "Physical Memory Dump",
        "evidence_file": str(memory_file.resolve()),
        "file_name": memory_file.name,
        "file_size_bytes": file_info.st_size,
        "sha256": file_hash,
        "operating_system": platform.platform(),
        "acquisition_tool": "Exterro FTK Imager",
        "acquisition_tool_version": None,
        "acquisition_method": "FTK Imager - Capture Memory",
        "source_tool": "Exterro FTK Imager",
        "collection_tool": "Python hashlib",
        "command": (
            "Manual FTK Imager GUI memory acquisition; "
            "no command-line acquisition command was used."
        ),
        "verification_timestamp_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "acquisition_timestamp_utc": None,
        "acquisition_timestamp_source": None,
        "file_last_modified_utc": datetime.fromtimestamp(
            file_info.st_mtime,
            timezone.utc,
        ).isoformat(),
        "limitations": [
            "Physical memory acquisition is performed separately using FTK Imager.",
            "This Python module verifies an existing dump and does not acquire RAM.",
            "The acquisition timestamp is unavailable until confirmed from the original acquisition record.",
            "The FTK Imager version is currently unverified and must be confirmed against the original acquisition record.",
            "The memory dump may contain sensitive information.",
            "A SHA-256 hash verifies the file contents at verification time but does not independently prove acquisition authenticity or completeness.",
        ],
    }

    return metadata


def write_memory_metadata(output_file, memory_file=MEMORY_FILE):
    """Write memory metadata to the supplied case output path."""

    output_file = Path(output_file)
    output_file.parent.mkdir(parents=True, exist_ok=True)

    metadata = collect_memory_metadata(memory_file)

    with output_file.open("w", encoding="utf-8") as file:
        json.dump(
            metadata,
            file,
            indent=4,
            ensure_ascii=False,
        )

    return metadata


if __name__ == "__main__":
    try:
        result = write_memory_metadata(OUTPUT_FILE)

        print("Memory evidence verified successfully!")
        print(f"File: {result['file_name']}")
        print(f"Size: {result['file_size_bytes']:,} bytes")
        print(f"SHA-256: {result['sha256']}")
        print(
            "Acquisition timestamp:",
            result["acquisition_timestamp_utc"],
        )
        print(f"Saved metadata to: {OUTPUT_FILE}")

    except (OSError, ValueError) as error:
        print(f"Memory verification failed: {error}")
