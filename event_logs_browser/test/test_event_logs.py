import json
import subprocess
import pytest

from pathlib import Path

from event_logs_browser.windows.event_logs import (
    collect_windows_event_logs,
)

from event_logs_browser.common.hashing import calculate_sha256


#
def test_windows_event_logs_collection_success(tmp_path, monkeypatch):
    def mock_subprocess_run(
        command,
        capture_output,
        text,
        check,
        timeout=None
    ):
        destination = Path(command[3])
        destination.write_bytes(b"Synthetic EVTX test evidence")

        return subprocess.CompletedProcess(
            command,
            0,
            stdout="Export successful",
            stderr=""
        )

    monkeypatch.setattr(
        "event_logs_browser.windows.event_logs.subprocess.run",
        mock_subprocess_run
    )

    result = collect_windows_event_logs(str(tmp_path))

    assert result["total_channels"] == 3
    assert result["successful_collections"] == 3
    assert result["failed_collections"] == 0

    metadata_path = (
        tmp_path
        / "historical_artifacts"
        / "windows_logs"
        / "event_logs_metadata.json"
    )

    assert metadata_path.is_file()

    saved_metadata = json.loads(
        metadata_path.read_text(encoding="utf-8")
    )

    assert saved_metadata == result

    for artifact in result["artifacts"]:
        assert artifact["status"] == "success"
        assert artifact["source_channel"]
        assert artifact["collection_timestamp"]
        assert artifact["sha256"]
        assert artifact["size_bytes"] > 0

        collected_file = Path(artifact["collected_path"])

        assert collected_file.is_file()
        assert artifact["sha256"] == calculate_sha256(
            str(collected_file)
        )#

#

def test_windows_event_logs_collection_failure(tmp_path, monkeypatch):
    """Test failed event log exports are recorded and temp files are cleaned."""

    def mock_subprocess_run(
        command,
        capture_output,
        text,
        check,
        timeout=None
    ):
        raise subprocess.CalledProcessError(
            1,
            command,
            stderr="Synthetic export failure"
        )

    monkeypatch.setattr(
        "event_logs_browser.windows.event_logs.subprocess.run",
        mock_subprocess_run
    )

    result = collect_windows_event_logs(
        str(tmp_path),
        channels=["Security"]
    )

    assert result["total_channels"] == 1
    assert result["successful_collections"] == 0
    assert result["failed_collections"] == 1

    artifact = result["artifacts"][0]

    assert artifact["status"] == "failed"
    assert "error" in artifact
    assert artifact["source_channel"] == "Security"

    assert not Path(artifact["collected_path"]).exists()

    # Verify that temporary directories were cleaned up.
    output_dir = (
        tmp_path
        / "historical_artifacts"
        / "windows_logs"
    )

    remaining_directories = [
        path for path in output_dir.iterdir()
        if path.is_dir()
    ]

    assert remaining_directories == []
    

def test_empty_channels_rejected(tmp_path):
    """Test that an empty channel list is rejected."""

    with pytest.raises(
        ValueError,
        match="At least one event log channel is required"
    ):
        collect_windows_event_logs(
            str(tmp_path),
            channels=[]
        )


def test_existing_evidence_not_overwritten(tmp_path, monkeypatch):
    """Test that existing EVTX evidence is preserved."""

    output_dir = (
        tmp_path
        / "historical_artifacts"
        / "windows_logs"
    )

    output_dir.mkdir(parents=True)

    existing_file = output_dir / "Security.evtx"
    existing_file.write_bytes(b"Original evidence")

    def mock_subprocess_run(*args, **kwargs):
        raise AssertionError(
            "wevtutil must not run when evidence already exists"
        )

    monkeypatch.setattr(
        "event_logs_browser.windows.event_logs.subprocess.run",
        mock_subprocess_run
    )

    result = collect_windows_event_logs(
        str(tmp_path),
        channels=["Security"]
    )

    assert result["successful_collections"] == 0
    assert result["failed_collections"] == 1
    assert existing_file.read_bytes() == b"Original evidence"


# ============================================================
# Test 5: Prevent collection when metadata already exists
# ============================================================

def test_existing_metadata_prevents_collection(tmp_path, monkeypatch):
    """Existing metadata must prevent a new collection."""

    # Create the event logs output directory.
    output_dir = (
        tmp_path
        / "historical_artifacts"
        / "windows_logs"
    )
    output_dir.mkdir(parents=True)

    # Create existing metadata to simulate a previous collection.
    metadata_path = output_dir / "event_logs_metadata.json"
    original_metadata = b'{"previous_collection": true}'
    metadata_path.write_bytes(original_metadata)

    # Mock wevtutil to ensure it is never executed.
    def mock_subprocess_run(*args, **kwargs):
        raise AssertionError(
            "wevtutil must not run when metadata already exists"
        )

    monkeypatch.setattr(
        "event_logs_browser.windows.event_logs.subprocess.run",
        mock_subprocess_run
    )

    # Verify that collection is rejected.
    import pytest

    with pytest.raises(FileExistsError):
        collect_windows_event_logs(
            str(tmp_path),
            channels=["Security"]
        )

    # Verify that the original metadata remains unchanged.
    assert metadata_path.read_bytes() == original_metadata


# ============================================================
# Test 6: Reject empty EVTX files
# ============================================================

def test_empty_evtx_file_is_rejected(tmp_path, monkeypatch):
    """An empty EVTX output must be rejected and cleaned up."""

    # Mock wevtutil to create an empty output file.
    def mock_subprocess_run(command, **kwargs):
        destination = Path(command[3])
        destination.write_bytes(b"")

        return subprocess.CompletedProcess(
            command, 0, stdout="", stderr=""
        )

    monkeypatch.setattr(
        "event_logs_browser.windows.event_logs.subprocess.run",
        mock_subprocess_run
    )

    # Run collection for one event log channel.
    result = collect_windows_event_logs(
        str(tmp_path),
        channels=["Security"]
    )

    artifact = result["artifacts"][0]

    # Verify that the empty output is marked as failed.
    assert artifact["status"] == "failed"
    assert "empty file" in artifact["error"].lower()

    # Verify that the invalid output file is removed.
    assert not Path(artifact["collected_path"]).exists()

    # Verify collection failure statistics.
    assert result["failed_collections"] == 1


# ============================================================
# Test 7: Handle SHA-256 calculation failures
# ============================================================

def test_hash_calculation_failure_is_recorded(tmp_path, monkeypatch):
    """A hash failure must not mark evidence as successfully collected."""

    # Mock wevtutil to create a non-empty EVTX file.
    def mock_subprocess_run(command, **kwargs):
        destination = Path(command[3])
        destination.write_bytes(b"Synthetic EVTX evidence")

        return subprocess.CompletedProcess(
            command, 0, stdout="", stderr=""
        )

    # Mock SHA-256 calculation to simulate a hashing error.
    def mock_calculate_sha256(path):
        raise OSError("Synthetic hash calculation failure")

    monkeypatch.setattr(
        "event_logs_browser.windows.event_logs.subprocess.run",
        mock_subprocess_run
    )

    monkeypatch.setattr(
        "event_logs_browser.windows.event_logs.calculate_sha256",
        mock_calculate_sha256
    )

    # Run collection for one event log channel.
    result = collect_windows_event_logs(
        str(tmp_path),
        channels=["Security"]
    )

    artifact = result["artifacts"][0]

    # Verify that the artifact is marked as failed.
    assert artifact["status"] == "failed"
    assert "hash calculation failure" in artifact["error"].lower()

    # Verify that collection statistics are correct.
    assert result["successful_collections"] == 0
    assert result["failed_collections"] == 1

    # Verify that the failed artifact is cleaned up.
    assert not Path(artifact["collected_path"]).exists()


# ============================================================
# Test 8: Preserve evidence when metadata saving fails
# ============================================================

def test_metadata_save_failure_preserves_collected_evidence(
    tmp_path,
    monkeypatch
):
    """Metadata save failure must not delete successfully collected evidence."""

    # Mock wevtutil to create a valid non-empty output file.
    def mock_subprocess_run(command, **kwargs):
        destination = Path(command[3])
        destination.write_bytes(b"Synthetic EVTX evidence")

        return subprocess.CompletedProcess(
            command, 0, stdout="", stderr=""
        )

    # Mock metadata saving to simulate a disk or permission error.
    def mock_save_metadata_json(metadata, output_path):
        raise OSError("Synthetic metadata save failure")

    monkeypatch.setattr(
        "event_logs_browser.windows.event_logs.subprocess.run",
        mock_subprocess_run
    )

    monkeypatch.setattr(
        "event_logs_browser.windows.event_logs.save_metadata_json",
        mock_save_metadata_json
    )

    # Verify that the metadata saving error is propagated.
    import pytest

    with pytest.raises(
        OSError,
        match="Synthetic metadata save failure"
    ):
        collect_windows_event_logs(
            str(tmp_path),
            channels=["Security"]
        )

    # Verify that successfully collected evidence is preserved.
    evidence_file = (
        tmp_path
        / "historical_artifacts"
        / "windows_logs"
        / "Security.evtx"
    )

    assert evidence_file.is_file()
    assert evidence_file.read_bytes() == b"Synthetic EVTX evidence"



# ============================================================
# Test 9: Reject invalid channel input
# ============================================================

def test_invalid_channels_are_rejected(tmp_path):
    """Invalid channel input must be rejected before collection."""

    import pytest

    # A string must not be accepted instead of a channel list.
    with pytest.raises(ValueError, match="list or tuple"):
        collect_windows_event_logs(
            str(tmp_path),
            channels="Security"
        )

    # Empty channel names must be rejected.
    with pytest.raises(ValueError, match="non-empty strings"):
        collect_windows_event_logs(
            str(tmp_path),
            channels=["Security", ""]
        )


# ============================================================
# Test 10: Reject duplicate output filenames
# ============================================================

def test_channel_filename_collisions_are_rejected(tmp_path):
    """Different channels must not produce the same output filename."""

    import pytest

    # These channel names produce the same sanitized filename.
    with pytest.raises(ValueError, match="collision"):
        collect_windows_event_logs(
            str(tmp_path),
            channels=["Example/Channel", "Example_Channel"]
        )


# ============================================================
# Test 11: Handle event log export timeout
# ============================================================

def test_event_log_export_timeout_is_recorded(tmp_path, monkeypatch):
    """A timed-out export must be recorded as failed."""

    # Simulate wevtutil exceeding its allowed execution time.
    def mock_subprocess_run(command, **kwargs):
        raise subprocess.TimeoutExpired(
            command,
            timeout=kwargs["timeout"],
            stderr="Synthetic timeout"
        )

    monkeypatch.setattr(
        "event_logs_browser.windows.event_logs.subprocess.run",
        mock_subprocess_run
    )

    # Run collection for one channel.
    result = collect_windows_event_logs(
        str(tmp_path),
        channels=["Security"],
        timeout_seconds=10
    )

    artifact = result["artifacts"][0]

    # Verify that timeout is recorded as a failure.
    assert artifact["status"] == "failed"
    assert "timed out" in artifact["error"].lower()

    # Verify collection statistics.
    assert result["successful_collections"] == 0
    assert result["failed_collections"] == 1

    # Verify that no final evidence file was created.
    assert not Path(artifact["collected_path"]).exists()

    # Verify that the temporary directory was cleaned up.
    output_dir = (
        tmp_path
        / "historical_artifacts"
        / "windows_logs"
    )

    remaining_files = list(output_dir.glob("*.evtx"))
    remaining_temp_dirs = [
        item for item in output_dir.iterdir()
        if item.is_dir()
    ]

    assert remaining_files == []
    assert remaining_temp_dirs == []


# ============================================================
# Test 12: Preserve evidence created during an export race
# ============================================================

def test_existing_evidence_created_during_export_is_preserved(
    tmp_path,
    monkeypatch
):
    """A file appearing during export must never be overwritten or deleted."""

    # Prepare the output directory.
    output_dir = (
        tmp_path
        / "historical_artifacts"
        / "windows_logs"
    )
    output_dir.mkdir(parents=True)

    # Define the destination that another process will create.
    existing_file = output_dir / "Security.evtx"
    original_content = b"Evidence created by another process"

    # Simulate an export that creates its temporary output while another
    # process creates the final destination.
    def mock_subprocess_run(command, **kwargs):

        # Create the temporary export output.
        temporary_file = Path(command[3])
        temporary_file.write_bytes(b"Synthetic EVTX evidence")

        # Simulate another process creating the final evidence file.
        existing_file.write_bytes(original_content)

        return subprocess.CompletedProcess(
            command,
            0,
            stdout="Export successful",
            stderr=""
        )

    monkeypatch.setattr(
        "event_logs_browser.windows.event_logs.subprocess.run",
        mock_subprocess_run
    )

    # Run collection.
    result = collect_windows_event_logs(
        str(tmp_path),
        channels=["Security"]
    )

    artifact = result["artifacts"][0]

    # The collector must report failure because the destination exists.
    assert artifact["status"] == "failed"

    # The evidence created by the other process must remain unchanged.
    assert existing_file.is_file()
    assert existing_file.read_bytes() == original_content

    # The collector must not report a successful collection.
    assert result["successful_collections"] == 0
    assert result["failed_collections"] == 1

    # Temporary output must be cleaned up.
    remaining_temp_dirs = [
        item for item in output_dir.iterdir()
        if item.is_dir()
    ]

    assert remaining_temp_dirs == []


#Test Timeout Parameter Validation (Reject 0, negative, non-integer, and non-numeric values)
@pytest.mark.parametrize(
    "timeout",
    [
        0,
        -1,
        True,
        1.5,
        "300",
        None,
    ],
)
def test_invalid_timeout_values_are_rejected(tmp_path, timeout):
    """Invalid timeout values must be rejected before collection."""

    with pytest.raises(
        ValueError,
        match="timeout_seconds must be a positive integer"
    ):
        collect_windows_event_logs(
            str(tmp_path),
            channels=["Security"],
            timeout_seconds=timeout
        )
        
        
#Test Reserved Windows filenames like CON, PRN, AUX, ...
def test_reserved_windows_channel_name_is_sanitized(tmp_path, monkeypatch):
    """Reserved Windows names must be prefixed to create safe filenames."""

    import subprocess
    from event_logs_browser.windows.event_logs import collect_windows_event_logs

    def fake_run(command, **kwargs):
        output_path = command[3]

        with open(output_path, "wb") as f:
            f.write(b"fake evtx content")

    monkeypatch.setattr(subprocess, "run", fake_run)

    result = collect_windows_event_logs(
        str(tmp_path),
        channels=["CON"]
    )

    artifact = result["artifacts"][0]

    assert artifact["status"] == "success"
    assert artifact["artifact_name"] == "_CON.evtx"
    assert (
        tmp_path
        / "historical_artifacts"
        / "windows_logs"
        / "_CON.evtx"
    ).exists()
    
    

# Test Whitespace validation
@pytest.mark.parametrize(
    "channel",
    [
        " Security",
        "Security ",
        "\tSecurity",
        "Security\t",
    ],
)
def test_channels_with_surrounding_whitespace_are_rejected(
    tmp_path, channel
):
    """Channel names with surrounding whitespace must be rejected."""

    with pytest.raises(ValueError):
        collect_windows_event_logs(
            str(tmp_path),
            channels=[channel]
        )
