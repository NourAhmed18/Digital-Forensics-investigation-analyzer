
import pytest

from event_logs_browser.common.hashing import calculate_sha256


def test_calculate_sha256(tmp_path):
    """
    Verify that SHA-256 calculation returns the expected hash.

    A temporary evidence file is created so the test does not
    write test artifacts into the project output directory.
    """

    evidence_file = tmp_path / "evidence.txt"

    evidence_file.write_text(
        "Digital Forensics Test Evidence",
        encoding="utf-8"
    )

    expected_hash = (
        "f24b16fee5ff66055de45dff21306196"
        "b67fa37075c447198ca04fcc374daf50"
    )

    result = calculate_sha256(str(evidence_file))

    assert result == expected_hash
    assert len(result) == 64


def test_calculate_sha256_missing_file(tmp_path):
    """
    Verify that hashing a nonexistent file raises FileNotFoundError.
    """

    missing_file = tmp_path / "missing_evidence.txt"

    with pytest.raises(FileNotFoundError):
        calculate_sha256(str(missing_file))
