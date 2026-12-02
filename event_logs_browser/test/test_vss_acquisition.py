
import os
import subprocess
from pathlib import Path

from event_logs_browser.browsers.vss_acquisition import (
    collect_chrome_database_from_vss,
)
from event_logs_browser.common.test_utils import create_test_output_dir


def get_existing_snapshot_device(shadow_id: str) -> str:
    """
    Get the device path of an existing VSS snapshot by its ID.
    Does not create or delete snapshots.
    """

    script = f"""
    $shadow = Get-CimInstance Win32_ShadowCopy |
        Where-Object {{ $_.ID -eq '{shadow_id}' }}

    if (-not $shadow) {{
        throw "Requested VSS snapshot was not found."
    }}

    $shadow.DeviceObject
    """

    process = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )

    if process.returncode != 0:
        raise RuntimeError(
            f"Could not locate VSS snapshot: {process.stderr}"
        )

    device_object = process.stdout.strip()

    if not device_object:
        raise RuntimeError("VSS device path is empty.")

    return device_object


def main():
    # Reuse the existing snapshot that was successfully created.
    # This test does not create or delete snapshots.
    snapshot_id = "{2658473C-725A-45BD-AD54-A03D74A68CB0}"

    snapshot_device = get_existing_snapshot_device(snapshot_id)

    system_drive = os.environ["SystemDrive"] + "\\"
    user_profile = os.environ["USERPROFILE"]

    profile_relative = os.path.relpath(
        user_profile,
        system_drive,
    )

    # Create a unique run directory inside the project output folder.
    run_dir = create_test_output_dir("Chrome_VSS_Run")
    destination = run_dir / "evidence"

    print("Using existing snapshot:", snapshot_device)
    print("Run directory:", run_dir)
    print("\nCollecting Chrome evidence...")

    result = collect_chrome_database_from_vss(
        device_object=snapshot_device,
        profile_relative_path=profile_relative,
        destination_dir=str(destination),
    )

    print("\nAcquisition completed!")
    print("Browser:", result["browser"])
    print("Files collected:", result["files_collected"])
    print("Integrity verified:", result["integrity_verified"])
    print("Metadata:", result["metadata_path"])

    for artifact in result["collected_files"]:
        print("\nFile:", artifact["artifact_name"])
        print("Original source:", artifact["original_source_path"])
        print("Snapshot source:", artifact["source_path"])
        print("SHA256:", artifact["sha256"])
        print("Verified:", artifact["integrity_verified"])


if __name__ == "__main__":
    main()
