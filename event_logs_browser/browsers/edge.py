import json
import sqlite3
import os
import tempfile
import multiprocessing
import queue
from pathlib import Path
from datetime import datetime, timezone

from event_logs_browser.common.hashing import calculate_sha256


def _sqlite_backup_worker(source_uri, temporary_path, result_queue):
    source_connection = None
    destination_connection = None

    try:
        source_connection = sqlite3.connect(
            source_uri,
            uri=True,
            timeout=5,
        )

        destination_connection = sqlite3.connect(
            temporary_path,
            timeout=5,
        )

        source_connection.backup(
            destination_connection,
            pages=256,
            sleep=0.1,
        )

        result_queue.put(("success", None))

    except Exception as exc:
        result_queue.put(
            ("error", f"{type(exc).__name__}: {exc}")
        )

    finally:
        if destination_connection is not None:
            destination_connection.close()

        if source_connection is not None:
            source_connection.close()



def create_sqlite_snapshot(
    source_db: Path,
    destination_db: Path,
    timeout_seconds: int = 30
):
    """
    Create a consistent SQLite snapshot without modifying
    the original database, with a hard timeout.
    """
    source_db = Path(source_db)
    destination_db = Path(destination_db)

    if not source_db.is_file():
        raise FileNotFoundError(
            f"Source database not found: {source_db}"
        )

    if destination_db.exists():
        raise FileExistsError(
            f"Snapshot already exists: {destination_db}"
        )

    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, int)
        or timeout_seconds <= 0
    ):
        raise ValueError(
            "timeout_seconds must be a positive integer"
        )

    if not destination_db.parent.is_dir():
        raise FileNotFoundError(
            f"Destination directory not found: {destination_db.parent}"
        )

    temporary_path = None
    process = None
    result_queue = None

    try:
        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{destination_db.name}.",
            suffix=".tmp",
            dir=str(destination_db.parent)
        )
        os.close(fd)

        temporary_path = Path(temporary_name)

        source_uri = (
            source_db.resolve().as_uri() + "?mode=ro"
        )

        context = multiprocessing.get_context("spawn")
        result_queue = context.Queue()

        process = context.Process(
            target=_sqlite_backup_worker,
            args=(
                source_uri,
                str(temporary_path),
                result_queue
            )
        )

        process.start()
        process.join(timeout_seconds)

        if process.is_alive():
            process.terminate()
            process.join()

            raise TimeoutError(
                f"SQLite backup exceeded {timeout_seconds} seconds"
            )

        try:
            status, message = result_queue.get(timeout=2)

        except queue.Empty:
            raise RuntimeError(
                "SQLite backup worker exited unexpectedly. "
                f"Exit code: {process.exitcode}"
            )

        if status != "success":
            raise RuntimeError(
                f"SQLite backup failed: {message}"
            )

        if (
            not temporary_path.is_file()
            or temporary_path.stat().st_size == 0
        ):
            raise RuntimeError(
                "SQLite backup produced an empty or missing database"
            )

        os.link(temporary_path, destination_db)

    finally:
        if process is not None and process.is_alive():
            process.terminate()
            process.join()

        if result_queue is not None:
            result_queue.close()
            result_queue.join_thread()

        if temporary_path is not None and temporary_path.exists():
            temporary_path.unlink()

    return destination_db



def collect_edge_artifacts(
    source_db: str,
    case_dir: str,
    browser_profile: str | None = None,
    direct_output: bool = False
):
    """
    Collect Microsoft Edge browsing history and download records.
    The original database is never modified.
    """

    source_db = Path(source_db)
    case_dir = Path(case_dir)

    output_dir = (
        case_dir
        if direct_output
        else (
            case_dir
            / "historical_artifacts"
            / "browser"
            / "edge"
        )
    )

    evidence_dir = output_dir / "evidence"

    snapshot_db = evidence_dir / "History"
    history_json = output_dir / "history.json"
    downloads_json = output_dir / "downloads.json"
    metadata_json = output_dir / "collection_metadata.json"

    if not source_db.exists():
        raise FileNotFoundError(
            f"Edge History database not found: {source_db}"
        )
    source_hash_before = calculate_sha256(str(source_db))

    if output_dir.exists() and any(output_dir.iterdir()):
        raise FileExistsError(
            f"Output directory already contains files: {output_dir}"
        )

    evidence_dir.mkdir(parents=True, exist_ok=True)

    create_sqlite_snapshot(source_db, snapshot_db)

    source_hash_after = calculate_sha256(str(source_db))

    source_unchanged = (
        source_hash_before == source_hash_after
    )

    snapshot_hash = calculate_sha256(str(snapshot_db))

    connection = sqlite3.connect(
        snapshot_db.resolve().as_uri() + "?mode=ro",
        uri=True
    )

    try:
        integrity_result = connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0]

        if integrity_result != "ok":
            raise sqlite3.DatabaseError(
                f"SQLite integrity check failed: {integrity_result}"
            )

        history_query = """
            SELECT
                id,
                url,
                title,
                visit_count,
                typed_count,
                last_visit_time
            FROM urls
            ORDER BY last_visit_time DESC
        """

        history_rows = connection.execute(
            history_query
        ).fetchall()

        history_records = [
            {
                "id": row[0],
                "browser_profile": browser_profile,
                "url": row[1],
                "title": row[2],
                "visit_count": row[3],
                "typed_count": row[4],
                "last_visit_time": row[5]
            }
            for row in history_rows
        ]

        downloads_query = """
            SELECT
                id,
                guid,
                current_path,
                target_path,
                start_time,
                end_time,
                received_bytes,
                total_bytes,
                state,
                danger_type,
                interrupt_reason,
                mime_type,
                original_mime_type
            FROM downloads
            ORDER BY start_time DESC
        """

        download_rows = connection.execute(
            downloads_query
        ).fetchall()

        download_records = [
            {
                "id": row[0],
                "browser_profile": browser_profile,
                "guid": row[1],
                "current_path": row[2],
                "target_path": row[3],
                "start_time": row[4],
                "end_time": row[5],
                "received_bytes": row[6],
                "total_bytes": row[7],
                "state": row[8],
                "danger_type": row[9],
                "interrupt_reason": row[10],
                "mime_type": row[11],
                "original_mime_type": row[12]
            }
            for row in download_rows
        ]

    finally:
        connection.close()

    with open(history_json, "w", encoding="utf-8") as file:
        json.dump(
            history_records,
            file,
            indent=4,
            ensure_ascii=False
        )

    with open(downloads_json, "w", encoding="utf-8") as file:
        json.dump(
            download_records,
            file,
            indent=4,
            ensure_ascii=False
        )

    artifacts = {}

    for artifact_path in [
        snapshot_db,
        history_json,
        downloads_json
    ]:
        artifacts[artifact_path.name] = {
            "path": str(artifact_path),
            "sha256": calculate_sha256(str(artifact_path)),
            "size_bytes": artifact_path.stat().st_size
        }

    collection_timestamp = datetime.now(timezone.utc).isoformat()

    metadata = {
        "browser": "Microsoft Edge",
        "browser_profile": browser_profile,
        "collection_tool": "Edge Browser Collector",
        "source_database": str(source_db.resolve()),
        "source_sha256_before": source_hash_before,
        "source_sha256_after": source_hash_after,
        "source_unchanged": source_unchanged,
        "collection_time_utc": collection_timestamp,
        "collection_timestamp_utc": collection_timestamp,
        "collection_method": "SQLite Backup API",
        "timestamp_format": {
            "format": "WebKit Timestamp",
            "unit": "microseconds",
            "epoch": "1601-01-01 00:00:00 UTC",
            "timezone": "UTC",
            "normalization": "Raw timestamps are preserved. UTC datetime conversion is handled by the Parser module."
        },
        "snapshot_database": str(snapshot_db),
        "snapshot_sha256": snapshot_hash,
        "integrity_verified": integrity_result == "ok",
        "history_records": len(history_records),
        "download_records": len(download_records),
        "artifacts": artifacts
    }

    with open(metadata_json, "w", encoding="utf-8") as file:
        json.dump(
            metadata,
            file,
            indent=4,
            ensure_ascii=False
        )

    return {
        "browser": "Microsoft Edge",
        "browser_profile": browser_profile,
        "history_records": len(history_records),
        "download_records": len(download_records),
        "integrity_verified": integrity_result == "ok",
        "source_unchanged": source_unchanged,
        "artifacts": artifacts,
        "metadata": str(metadata_json)
    }



def collect_all_edge_profiles(
    vss_user_data_dir: str | None = None,
    case_dir: str | None = None
):
    """
    Automatically discover and collect Edge History databases
    from all available browser profiles.

    If vss_user_data_dir is provided, use that directory.
    Otherwise, use the default Edge User Data directory.
    """

    if case_dir is None:
        raise ValueError("case_dir must be provided.")

    case_dir = Path(case_dir)

    # Automatically detect the default Edge User Data directory.
    if vss_user_data_dir is None:
        local_app_data = os.environ.get("LOCALAPPDATA")

        if not local_app_data:
            raise EnvironmentError(
                "LOCALAPPDATA environment variable is not available."
            )

        user_data_dir = (
            Path(local_app_data)
            / "Microsoft"
            / "Edge"
            / "User Data"
        )
        collection_method = "Live User Data"
    else:
        user_data_dir = Path(vss_user_data_dir)
        collection_method = "Windows Volume Shadow Copy"

    if not user_data_dir.exists() or not user_data_dir.is_dir():
        raise FileNotFoundError(
            f"Edge User Data directory not found: {user_data_dir}"
        )

    # Discover all profiles containing a History database.
    profiles = sorted(
        [
            profile_dir
            for profile_dir in user_data_dir.iterdir()
            if profile_dir.is_dir()
            and (profile_dir / "History").is_file()
        ],
        key=lambda path: path.name.lower()
    )

    if not profiles:
        raise FileNotFoundError(
            f"No Edge profiles with History databases found in: "
            f"{user_data_dir}"
        )

    browser_output_root = (
        case_dir
        / "historical_artifacts"
        / "browser"
        / "edge"
    )

    profiles_root = browser_output_root / "profiles"

    if browser_output_root.exists() and any(browser_output_root.iterdir()):
        raise FileExistsError(
            f"Output directory already contains files: {browser_output_root}"
        )

    profiles_root.mkdir(parents=True, exist_ok=True)

    results = []
    failed_profiles = []

    for profile_dir in profiles:
        profile_name = profile_dir.name
        source_db = profile_dir / "History"
        profile_case_dir = profiles_root / profile_name

        print(f"Collecting Edge profile: {profile_name}")

        try:
            result = collect_edge_artifacts(
                str(source_db),
                str(profile_case_dir),
                browser_profile=profile_name,
                direct_output=True
            )

            results.append({
                "browser_profile": profile_name,
                "status": "success",
                "history_records": result["history_records"],
                "download_records": result["download_records"],
                "integrity_verified": result["integrity_verified"],
                "source_unchanged": result["source_unchanged"],
                "metadata_path": str(
                    profile_case_dir / "collection_metadata.json"
                )
            })

        except Exception as exc:
            failed_profiles.append({
                "browser_profile": profile_name,
                "status": "failed",
                "error": f"{type(exc).__name__}: {exc}"
            })

    summary = {
        "browser": "Microsoft Edge",
        "collection_method": collection_method,
        "source_user_data_directory": str(user_data_dir.resolve()),
        "profiles_discovered": len(profiles),
        "profiles_collected": len(results),
        "profiles_failed": len(failed_profiles),
        "total_history_records": sum(
            item["history_records"] for item in results
        ),
        "total_download_records": sum(
            item["download_records"] for item in results
        ),
        "all_profiles_integrity_verified": (
            len(results) > 0
            and all(item["integrity_verified"] for item in results)
        ),
        "profiles": results,
        "failed_profiles": failed_profiles
    }

    summary_path = browser_output_root / "summary.json"

    with open(summary_path, "w", encoding="utf-8") as file:
        json.dump(
            summary,
            file,
            indent=4,
            ensure_ascii=False
        )

    summary["summary_path"] = str(summary_path.resolve())

    return summary

