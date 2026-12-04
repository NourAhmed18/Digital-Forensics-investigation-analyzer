
import pytest
from pathlib import Path

from event_logs_browser.common.evidence_copy import copy_evidence
from event_logs_browser.common.hashing import calculate_sha256


def test_copy_evidence_success(tmp_path):
    source = tmp_path / "source_evidence.txt"

    destination = (
        tmp_path
        / "case_001"
        / "historical_artifacts"
        / "source_evidence.txt"
    )

    content = "Digital Forensics Test Evidence"
    source.write_text(content, encoding="utf-8")

    result = copy_evidence(str(source), str(destination))

    # Both files should exist
    assert source.is_file()
    assert destination.is_file()

    # Content should be identical
    assert source.read_bytes() == destination.read_bytes()

    # Original should remain unchanged
    assert source.read_text(encoding="utf-8") == content

    # Hashes should match
    assert result["source_sha256"] == result["copied_sha256"]
    assert result["source_sha256"] == calculate_sha256(str(source))

    # Metadata should confirm integrity
    assert result["integrity_verified"] is True

    # Returned paths should be absolute
    assert Path(result["source_path"]).is_absolute()
    assert Path(result["destination_path"]).is_absolute()


def test_copy_evidence_missing_source(tmp_path):
    source = tmp_path / "missing.txt"
    destination = tmp_path / "case_001" / "copy.txt"

    with pytest.raises(FileNotFoundError):
        copy_evidence(str(source), str(destination))

    # Destination should not be created
    assert not destination.exists()


def test_copy_evidence_same_source_and_destination(tmp_path):
    source = tmp_path / "evidence.txt"
    source.write_text("Original evidence", encoding="utf-8")

    with pytest.raises(ValueError):
        copy_evidence(str(source), str(source))

    # Original must remain unchanged
    assert source.read_text(encoding="utf-8") == "Original evidence"


def test_copy_evidence_existing_destination(tmp_path):
    source = tmp_path / "source.txt"
    destination = tmp_path / "destination.txt"

    source.write_text("New evidence", encoding="utf-8")
    destination.write_text("Existing evidence", encoding="utf-8")

    with pytest.raises(FileExistsError):
        copy_evidence(str(source), str(destination))

    # Existing destination must not be overwritten
    assert destination.read_text(encoding="utf-8") == "Existing evidence"
