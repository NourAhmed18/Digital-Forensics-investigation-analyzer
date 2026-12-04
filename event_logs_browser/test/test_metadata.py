
import json
from datetime import datetime

import pytest

from event_logs_browser.common.metadata import (
    create_artifact_metadata,
    save_metadata_json,
)


def create_test_files(tmp_path):
    """Create temporary source and collected evidence files."""

    source_file = tmp_path / "source.txt"
    collected_file = tmp_path / "collected.txt"

    evidence_content = "Digital Forensics Test Evidence"

    source_file.write_text(evidence_content, encoding="utf-8")
    collected_file.write_text(evidence_content, encoding="utf-8")

    return source_file, collected_file


def test_create_artifact_metadata(tmp_path):
    """
    Verify that artifact metadata contains the correct evidence details.

    Check file paths, artifact type, size, SHA-256, collection tool,
    file format, and timestamp.
    """

    source_file, collected_file = create_test_files(tmp_path)

    metadata = create_artifact_metadata(
        source_path=str(source_file),
        collected_path=str(collected_file),
        artifact_type="Test File",
        collection_tool="Pytest"
    )

    assert metadata["artifact_name"] == "collected.txt"
    assert metadata["artifact_type"] == "Test File"

    assert metadata["source_path"] == str(source_file.resolve())
    assert metadata["collected_path"] == str(collected_file.resolve())

    assert metadata["original_file_format"] == ".txt"
    assert metadata["size_bytes"] == collected_file.stat().st_size

    assert len(metadata["sha256"]) == 64
    assert metadata["collection_tool"] == "Pytest"

    # Verify that the timestamp is valid and timezone-aware.
    timestamp = datetime.fromisoformat(
        metadata["collection_timestamp"]
    )

    assert timestamp.tzinfo is not None


def test_metadata_sha256_matches_collected_file(tmp_path):
    """
    Verify that the SHA-256 stored in metadata matches the collected file.

    This ensures that the metadata correctly identifies the evidence
    file at the time of collection.
    """

    source_file, collected_file = create_test_files(tmp_path)

    metadata = create_artifact_metadata(
        source_path=str(source_file),
        collected_path=str(collected_file),
        artifact_type="Test File",
        collection_tool="Pytest"
    )

    from event_logs_browser.common.hashing import calculate_sha256

    expected_hash = calculate_sha256(str(collected_file))

    assert metadata["sha256"] == expected_hash


def test_missing_source_file(tmp_path):
    """
    Verify that metadata creation fails when the original source
    evidence file does not exist.
    """

    collected_file = tmp_path / "collected.txt"
    collected_file.write_text("Evidence", encoding="utf-8")

    missing_source = tmp_path / "missing_source.txt"

    with pytest.raises(FileNotFoundError):
        create_artifact_metadata(
            source_path=str(missing_source),
            collected_path=str(collected_file),
            artifact_type="Test File",
            collection_tool="Pytest"
        )


def test_missing_collected_file(tmp_path):
    """
    Verify that metadata creation fails when the collected evidence
    file does not exist.
    """

    source_file = tmp_path / "source.txt"
    source_file.write_text("Evidence", encoding="utf-8")

    missing_collected = tmp_path / "missing_collected.txt"

    with pytest.raises(FileNotFoundError):
        create_artifact_metadata(
            source_path=str(source_file),
            collected_path=str(missing_collected),
            artifact_type="Test File",
            collection_tool="Pytest"
        )


def test_save_metadata_json(tmp_path):
    """
    Verify that metadata is saved as valid JSON.

    Also verify that the function creates missing parent directories
    and returns the absolute output path.
    """

    metadata = {
        "artifact_name": "evidence.txt",
        "artifact_type": "Test File",
        "sha256": "a" * 64,
        "collection_tool": "Pytest"
    }

    output_file = tmp_path / "metadata" / "case1" / "metadata.json"

    saved_path = save_metadata_json(
        metadata=metadata,
        output_path=str(output_file)
    )

    assert output_file.is_file()
    assert saved_path == str(output_file.resolve())

    with output_file.open(encoding="utf-8") as file:
        saved_metadata = json.load(file)

    assert saved_metadata == metadata


def test_save_metadata_does_not_overwrite_existing_file(tmp_path):
    """
    Verify that existing metadata is never overwritten.

    This protects previously recorded forensic metadata from
    accidental replacement.
    """

    output_file = tmp_path / "metadata.json"

    original_content = '{"case": "original"}'
    output_file.write_text(original_content, encoding="utf-8")

    new_metadata = {
        "case": "new"
    }

    with pytest.raises(FileExistsError):
        save_metadata_json(
            metadata=new_metadata,
            output_path=str(output_file)
        )

    # Verify that the original metadata remains unchanged.
    assert output_file.read_text(encoding="utf-8") == original_content
