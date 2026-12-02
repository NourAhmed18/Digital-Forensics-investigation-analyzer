
import shutil
import sqlite3
from pathlib import Path

from event_logs_browser.common.hashing import calculate_sha256
from event_logs_browser.common.test_utils import create_unique_output_dir


def get_latest_chrome_evidence(project_root: Path) -> Path:
    """Find the latest Chrome VSS run containing an acquired History DB."""

    output_root = project_root / "output"

    runs = sorted(
        output_root.glob("Chrome_VSS_Run_*"),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )

    for run_dir in runs:
        evidence_dir = run_dir / "evidence"

        if (evidence_dir / "History").is_file():
            return evidence_dir

    raise FileNotFoundError(
        "No Chrome VSS evidence was found. "
        "Run test_vss_acquisition.py first."
    )


def hash_evidence_files(evidence_dir: Path) -> dict:
    """Calculate hashes for all files in the evidence package."""

    return {
        str(file.relative_to(evidence_dir)): calculate_sha256(str(file))
        for file in evidence_dir.rglob("*")
        if file.is_file()
    }


def main():
    project_root = Path(__file__).resolve().parents[2]

    # Locate the evidence produced by the latest acquisition run.
    evidence_dir = get_latest_chrome_evidence(project_root)

    evidence_db = evidence_dir / "History"

    # Create a unique working directory beside the evidence package.
    run_dir = evidence_dir.parent
    working_dir = create_unique_output_dir(run_dir, "working")

    # Record hashes before analysis.
    evidence_hashes_before = hash_evidence_files(evidence_dir)

    # Copy the complete acquired package.
    shutil.copytree(evidence_dir, working_dir / "evidence_copy")

    working_evidence_dir = working_dir / "evidence_copy"
    working_db = working_evidence_dir / "History"

    print("Evidence directory:", evidence_dir)
    print("Working directory:", working_dir)
    print("Evidence copied to working directory.")

    journal = working_evidence_dir / "History-journal"
    wal = working_evidence_dir / "History-wal"

    print("Journal available:", journal.is_file())
    print("WAL available:", wal.is_file())

    # Open the working copy normally.
    # SQLite may perform journal recovery on this copy.
    connection = sqlite3.connect(str(working_db))

    try:
        integrity = connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0]

        history_count = connection.execute(
            "SELECT COUNT(*) FROM urls"
        ).fetchone()[0]

        downloads_count = connection.execute(
            "SELECT COUNT(*) FROM downloads"
        ).fetchone()[0]

        print("\nSQLite Integrity:", integrity)
        print("History Records:", history_count)
        print("Download Records:", downloads_count)

    finally:
        connection.close()

    # Verify that the acquired evidence was not modified.
    evidence_hashes_after = hash_evidence_files(evidence_dir)

    unchanged = evidence_hashes_before == evidence_hashes_after

    print("\nOriginal evidence unchanged:", unchanged)

    if integrity != "ok":
        raise RuntimeError("SQLite integrity check failed.")

    if not unchanged:
        raise RuntimeError("Acquired evidence was modified.")

    print("\nPASS: SQLite analysis completed on working copy.")


if __name__ == "__main__":
    main()
