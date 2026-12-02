
import os
import subprocess
from pathlib import Path

from event_logs_browser.browsers.vss_acquisition import (
    collect_all_edge_profiles_from_vss,
)
from event_logs_browser.common.test_utils import create_test_output_dir


def get_existing_snapshot_device(shadow_id: str) -> str:
    """
    Get the device path of an existing VSS snapshot.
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

    # Use the existing retained VSS snapshot.
    snapshot_id = "{2658473C-725A-45BD-AD54-A03D74A68CB0}"

    snapshot_device = get_existing_snapshot_device(snapshot_id)

    # Determine the current Windows user's profile path.
    system_drive = os.environ["SystemDrive"] + "\\"
    user_profile = os.environ["USERPROFILE"]

    profile_relative = os.path.relpath(
        user_profile,
        system_drive,
    )

    # Create a unique run directory inside the project output folder.
    run_dir = create_test_output_dir("Edge_VSS_Run")

    # Store the original acquired evidence separately.
    destination = run_dir / "evidence"

    print("Using existing snapshot:", snapshot_device)
    print("Run directory:", run_dir)
    print("\nCollecting all Edge profiles...")

    # Collect all Edge profiles from the existing VSS snapshot.
    result = collect_all_edge_profiles_from_vss(
        device_object=snapshot_device,
        profile_relative_path=profile_relative,
        destination_dir=str(destination),
    )

    print("\nEdge acquisition completed!")
    print("Profiles discovered:", result["profiles_discovered"])
    print("Profiles collected:", result["profiles_collected"])
    print("Files collected:", result["files_collected"])
    print("Integrity verified:", result["integrity_verified"])
    print("Metadata:", result["metadata_path"])

    # Display details for each collected profile and artifact.
    for profile in result["profiles"]:

        print("\nProfile:", profile["profile_name"])
        print("Files:", profile["files_collected"])
        print("Integrity:", profile["integrity_verified"])

        for artifact in profile["collected_files"]:
            print("  File:", artifact["artifact_name"])
            print("  SHA256:", artifact["sha256"])
            print("  Verified:", artifact["integrity_verified"])

    print("\nRun completed successfully.")
    print("Evidence location:", destination)


if __name__ == "__main__":
    main()
