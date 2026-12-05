
import os
import platform
import subprocess
from pathlib import Path

import pytest

from event_logs_browser.browsers.vss_acquisition import (
    collect_all_firefox_profiles_from_vss,
)
from event_logs_browser.browsers.firefox import (
    collect_firefox_artifacts,
)
from event_logs_browser.common.hashing import calculate_sha256
from event_logs_browser.common.test_utils import create_test_output_dir


pytestmark = pytest.mark.skipif(
    platform.system() != "Windows",
    reason="VSS integration test requires Windows",
)


def get_existing_snapshot_device(shadow_id: str) -> str:
    """Get the device path of an existing VSS snapshot."""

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


def test_firefox_vss_integration():
    # Reuse the existing snapshot used by the Chrome and Edge tests.
    # This test does not create or delete snapshots.
    snapshot_id = "{2658473C-725A-45BD-AD54-A03D74A68CB0}"

    try:
        snapshot_device = get_existing_snapshot_device(snapshot_id)
    except RuntimeError as exc:
        if "Requested VSS snapshot was not found." in str(exc):
            pytest.skip("Required VSS snapshot is not available.")
        raise

    # Identify the current Windows user profile.
    system_drive = os.environ["SystemDrive"] + "\\"
    user_profile = os.environ["USERPROFILE"]

    profile_relative = os.path.relpath(
        user_profile,
        system_drive,
    )

    # Create a unique output directory for this test run.
    run_dir = create_test_output_dir("Firefox_VSS_Run")

    acquisition_dir = run_dir / "evidence"
    case_dir = run_dir / "analysis"

    print("\nUsing existing snapshot:", snapshot_device)
    print("Run directory:", run_dir)

    # Step 1: Acquire Firefox profiles from the VSS snapshot.
    acquisition = collect_all_firefox_profiles_from_vss(
        device_object=snapshot_device,
        profile_relative_path=profile_relative,
        destination_dir=str(acquisition_dir),
    )

    print("\nFirefox acquisition completed.")
    print("Profiles discovered:", acquisition.get("profiles_discovered"))
    print("Profiles collected:", acquisition["profiles_collected"])
    print("Integrity verified:", acquisition["integrity_verified"])

    assert acquisition["integrity_verified"] is True
    assert acquisition["profiles_collected"] > 0, (
        "No Firefox profiles were collected from the VSS snapshot."
    )

    # Step 2: Analyze each acquired Firefox profile.
    analyzed_profiles = 0

    for profile_dir in acquisition_dir.iterdir():
        if not profile_dir.is_dir():
            continue

        source_db = profile_dir / "places.sqlite"

        if not source_db.is_file():
            continue

        # Record the acquired evidence hash before analysis.
        original_hash = calculate_sha256(str(source_db))

        result = collect_firefox_artifacts(
            source_db=str(source_db),
            case_dir=str(case_dir),
            profile_name=profile_dir.name,
        )

        # Verify that analysis did not modify the acquired database.
        final_hash = calculate_sha256(str(source_db))

        assert result["integrity_verified"] is True
        assert original_hash == final_hash, (
            f"Original Firefox evidence was modified: {profile_dir.name}"
        )

        analyzed_profiles += 1

        print(f"\nProfile: {profile_dir.name}")
        print("History records:", result["history_records"])
        print("Download records:", result["download_records"])
        print("SQLite integrity:", result["integrity_verified"])
        print("Original evidence unchanged:", original_hash == final_hash)

    # At least one acquired profile must be analyzed successfully.
    assert analyzed_profiles > 0, (
        "No acquired Firefox profile contained places.sqlite."
    )

    print("\nPASS: Firefox VSS acquisition and analysis completed.")
    print("Profiles analyzed:", analyzed_profiles)


