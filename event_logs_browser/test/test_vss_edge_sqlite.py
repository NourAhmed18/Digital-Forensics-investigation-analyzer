
import shutil
import sqlite3
from pathlib import Path

from event_logs_browser.common.hashing import calculate_sha256
from event_logs_browser.common.test_utils import create_unique_output_dir


def get_file_hashes(directory: Path) -> dict:
    """Calculate SHA-256 hashes for every file recursively."""

    return {
        file.relative_to(directory).as_posix():
            calculate_sha256(str(file))
        for file in directory.rglob("*")
        if file.is_file()
    }


def main():

    # Locate the project output directory.
    project_root = Path(__file__).resolve().parents[2]
    output_root = project_root / "output"

    if not output_root.is_dir():
        raise FileNotFoundError("Project output directory not found.")

    # Find the latest completed Edge acquisition run.
    run_dirs = sorted(
        output_root.glob("Edge_VSS_Run_*"),
        key=lambda path: path.name,
        reverse=True,
    )

    run_dir = next(
        (
            directory
            for directory in run_dirs
            if (
                directory / "evidence" / "browser_metadata.json"
            ).is_file()
        ),
        None,
    )

    if run_dir is None:
        raise FileNotFoundError(
            "No completed Edge VSS acquisition run was found."
        )

    # Locate original acquired evidence.
    evidence_dir = run_dir / "evidence"

    evidence_hashes_before = get_file_hashes(evidence_dir)

    if not evidence_hashes_before:
        raise RuntimeError("The Edge evidence directory is empty.")

    # Create a unique working directory inside the same run.
    working_dir = create_unique_output_dir(run_dir, "working")

    print("Using acquisition run:", run_dir)
    print("Working directory:", working_dir)

    try:
        # Copy the complete evidence package.
        shutil.copytree(evidence_dir, working_dir, dirs_exist_ok=True)

        print("\nEvidence copied to working directory.")

        results = []
        failed_profiles = []

        # Find all profile directories containing History.
        profile_dirs = sorted(
            [
                directory
                for directory in working_dir.iterdir()
                if directory.is_dir()
                and (directory / "History").is_file()
            ],
            key=lambda path: path.name,
        )

        if not profile_dirs:
            raise RuntimeError(
                "No Edge profiles found in the working directory."
            )

        print("Profiles found:", len(profile_dirs))

        # Analyze each profile's working copy.
        for profile_dir in profile_dirs:

            profile_name = profile_dir.name
            history_db = profile_dir / "History"

            print("\n" + "=" * 45)
            print("Profile:", profile_name)

            connection = None

            try:
                connection = sqlite3.connect(
                    f"file:{history_db.as_posix()}?mode=rw",
                    uri=True,
                )

                integrity = connection.execute(
                    "PRAGMA integrity_check"
                ).fetchone()[0]

                if integrity != "ok":
                    raise sqlite3.DatabaseError(
                        f"Integrity check failed: {integrity}"
                    )

                tables = {
                    row[0]
                    for row in connection.execute(
                        "SELECT name FROM sqlite_master "
                        "WHERE type='table'"
                    )
                }

                history_count = None
                downloads_count = None

                if "urls" in tables:
                    history_count = connection.execute(
                        "SELECT COUNT(*) FROM urls"
                    ).fetchone()[0]

                if "downloads" in tables:
                    downloads_count = connection.execute(
                        "SELECT COUNT(*) FROM downloads"
                    ).fetchone()[0]

                print("SQLite Integrity:", integrity)
                print("History Records:", history_count)
                print("Download Records:", downloads_count)

                results.append({
                    "profile": profile_name,
                    "integrity": integrity,
                    "history_records": history_count,
                    "download_records": downloads_count,
                })

            except sqlite3.Error as error:

                print("SQLite Error:", error)
                failed_profiles.append(profile_name)

                results.append({
                    "profile": profile_name,
                    "error": str(error),
                })

            finally:
                if connection is not None:
                    connection.close()

        # Verify original evidence remains unchanged.
        evidence_hashes_after = get_file_hashes(evidence_dir)

        unchanged = evidence_hashes_before == evidence_hashes_after

        print("\n" + "=" * 45)
        print("FINAL RESULTS")
        print("=" * 45)

        print("Profiles tested:", len(results))
        print("Profiles failed:", len(failed_profiles))
        print("Original evidence unchanged:", unchanged)

        if failed_profiles:
            print("Failed profiles:", failed_profiles)

        if not unchanged:
            raise RuntimeError(
                "Original Edge evidence was modified."
            )

        if failed_profiles:
            raise RuntimeError(
                "SQLite integrity failed for one or more profiles."
            )

        print("\nPASS: All Edge profiles passed SQLite testing.")
        print("Analysis was performed on working copies only.")

    except Exception:
        print("\nEdge SQLite analysis failed.")
        print("Working copy retained for investigation:", working_dir)
        raise


if __name__ == "__main__":
    main()
