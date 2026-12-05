
import os
import re
import shutil
import subprocess
import tempfile

from datetime import datetime, timezone
from pathlib import Path

from event_logs_browser.common.hashing import calculate_sha256
from event_logs_browser.common.metadata import save_metadata_json


# Default Windows Event Log channels.
DEFAULT_LOGS = [
    "Security",
    "System",
    "Application",
]


# Windows reserved device names that cannot be used as filenames.
RESERVED_WINDOWS_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


def _validate_channels(channels: list[str]) -> list[str]:
    """Validate channels and prevent duplicate output filenames."""

    # Channels must be supplied as a list or tuple.
    if not isinstance(channels, (list, tuple)):
        raise ValueError("Channels must be provided as a list or tuple.")

    # At least one channel is required.
    if not channels:
        raise ValueError("At least one event log channel is required.")

    validated = []
    used_filenames = set()

    for channel in channels:

        # Reject invalid channel values.
        if not isinstance(channel, str) or not channel.strip():
            raise ValueError("Event log channel names must be non-empty strings.")

        # Reject leading or trailing whitespace instead of silently changing names.
        if channel != channel.strip():
            raise ValueError(
                f"Event log channel contains surrounding whitespace: {channel!r}"
            )

        # Convert characters that are invalid in Windows filenames.
        safe_name = re.sub(
            r'[<>:"/\\|?*\x00-\x1f]',
            "_",
            channel
        ).rstrip(" .")

        # Reject names that cannot produce a safe filename.
        if not safe_name or safe_name in {".", ".."}:
            raise ValueError(
                f"Invalid event log channel filename: {channel!r}"
            )

        # Avoid Windows reserved device names.
        if safe_name.split(".")[0].upper() in RESERVED_WINDOWS_NAMES:
            safe_name = f"_{safe_name}"

        # Windows filenames are case-insensitive.
        filename_key = f"{safe_name}.evtx".casefold()

        # Reject duplicate channels and filename collisions.
        if filename_key in used_filenames:
            raise ValueError(
                f"Duplicate channel or output filename collision: {channel}"
            )

        used_filenames.add(filename_key)
        validated.append(channel)

    return validated


def _get_error_message(error: Exception) -> str:
    """Build a useful error message from subprocess or filesystem failures."""

    message = str(error)

    # Include stderr when wevtutil provides it.
    stderr = getattr(error, "stderr", None)

    if stderr:
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", errors="replace")

        message = f"{message}; stderr: {stderr}"

    return message


def collect_windows_event_logs(
    case_dir: str,
    channels: list[str] | None = None,
    timeout_seconds: int = 300
) -> dict:
    """
    Export Windows Event Logs into the case directory.

    Original Windows Event Logs are not modified.
    Each exported EVTX file is verified using SHA-256.
    Existing evidence and metadata are never overwritten.

    Temporary files are stored in a unique temporary directory.
    Final evidence is published using an exclusive hard link.
    """

    # Use the default channels when none are supplied.
    if channels is None:
        channels = DEFAULT_LOGS.copy()

    # Validate channel names and output filename collisions.
    channels = _validate_channels(channels)

    # Validate the subprocess timeout.
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, int)
        or timeout_seconds <= 0
    ):
        raise ValueError("timeout_seconds must be a positive integer.")

    # Prepare the case output directory.
    case_path = Path(case_dir)

    output_dir = (
        case_path
        / "historical_artifacts"
        / "windows_logs"
    )

    output_dir.mkdir(parents=True, exist_ok=True)

    # Refuse to start if metadata from a previous collection exists.
    metadata_path = output_dir / "event_logs_metadata.json"

    if metadata_path.exists():
        raise FileExistsError(
            f"Metadata file already exists. "
            f"Refusing to start a new collection: {metadata_path}"
        )

    results = []

    for channel in channels:

        # Generate a safe output filename.
        safe_name = re.sub(
            r'[<>:"/\\|?*\x00-\x1f]',
            "_",
            channel
        ).rstrip(" .")

        if safe_name.split(".")[0].upper() in RESERVED_WINDOWS_NAMES:
            safe_name = f"_{safe_name}"

        destination = output_dir / f"{safe_name}.evtx"

        # Initialize artifact metadata.
        artifact_result = {
            "artifact_name": destination.name,
            "artifact_type": "Windows Event Log",
            "source_channel": channel,
            "source_path": f"Windows Event Log: {channel}",
            "collected_path": str(destination.resolve()),
            "collection_timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "original_file_format": ".evtx",
            "collection_tool": "wevtutil",
        }

        # Keep track of the temporary directory owned by this operation.
        temporary_dir = None

        try:
            # Never overwrite evidence that already exists.
            if destination.exists():
                raise FileExistsError(
                    f"Destination already exists: {destination}"
                )

            # Create a unique temporary directory inside the output directory.
            # This ensures the temporary file and final evidence are on the
            # same filesystem, which is required for hard-link publication.
            temporary_dir = Path(
                tempfile.mkdtemp(
                    prefix=f".{safe_name}.",
                    dir=str(output_dir)
                )
            )

            temporary_file = temporary_dir / f"{safe_name}.evtx"

            # Build the wevtutil export command.
            command = [
                "wevtutil",
                "epl",
                channel,
                str(temporary_file),
                "/ow:false",
            ]

            # Run the export with a timeout.
            subprocess.run(
                command,
                capture_output=True,
                text=True,
                check=True,
                timeout=timeout_seconds,
            )

            # Verify that the export created a regular file.
            if not temporary_file.is_file():
                raise OSError(
                    "Event log export did not create a valid file."
                )

            # Reject empty export files.
            file_size = temporary_file.stat().st_size

            if file_size == 0:
                raise OSError(
                    "Event log export produced an empty file."
                )

            # Calculate SHA-256 before publishing the evidence.
            file_hash = calculate_sha256(str(temporary_file))

            # Publish evidence without replacing an existing destination.
            # os.link fails if the destination already exists.
            os.link(temporary_file, destination)

            # Record verified evidence information.
            artifact_result["size_bytes"] = file_size
            artifact_result["sha256"] = file_hash
            artifact_result["status"] = "success"

        except (
            subprocess.SubprocessError,
            OSError,
        ) as error:

            # Record the failure without deleting an existing destination.
            artifact_result["status"] = "failed"
            artifact_result["error"] = _get_error_message(error)

        finally:
            # Remove only the temporary directory created by this operation.
            # The published evidence is a separate hard link and is preserved.
            if temporary_dir is not None:
                try:
                    shutil.rmtree(temporary_dir)

                except OSError as cleanup_error:
                    artifact_result["cleanup_error"] = str(
                        cleanup_error
                    )

        # Add the artifact result to the collection report.
        results.append(artifact_result)

    # Build collection metadata.
    metadata = {
        "collection_timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "collection_tool": "Windows Event Logs Collector",
        "total_channels": len(channels),
        "successful_collections": sum(
            item["status"] == "success"
            for item in results
        ),
        "failed_collections": sum(
            item["status"] == "failed"
            for item in results
        ),
        "artifacts": results,
    }

    # Save metadata without overwriting an existing metadata file.
    save_metadata_json(
        metadata,
        str(metadata_path)
    )

    return metadata
