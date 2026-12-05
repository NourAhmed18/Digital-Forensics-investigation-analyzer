
from pathlib import Path

from parser.linux_logs_parser import (
    parse_linux_system_logs,
    parse_linux_audit_logs,
    parse_systemd_journal
)

from parser.database.linux_logs_writer import store_linux_logs


PROJECT_ROOT = Path(__file__).resolve().parent.parent

SAMPLE_DIRECTORY = PROJECT_ROOT / "sample_data" / "linux_logs"

CASE_ID = "LINUX-LOGS-SAMPLE"


PIPELINE_FILES = [
    {
        "name": "Linux System Logs",
        "path": SAMPLE_DIRECTORY / "files" / "syslog.log",
        "parser": parse_linux_system_logs
    },
    {
        "name": "Linux Audit Logs",
        "path": SAMPLE_DIRECTORY / "files" / "audit.log",
        "parser": parse_linux_audit_logs
    },
    {
        "name": "Linux Systemd Journal",
        "path": SAMPLE_DIRECTORY / "journal" / "systemd-journal.export",
        "parser": parse_systemd_journal
    }
]


def process_linux_evidence(file_info):
    """Parse and store one Linux evidence file."""

    file_name = file_info["name"]
    source_file = file_info["path"]
    parser_function = file_info["parser"]

    print("\n" + "=" * 60)
    print(f"Processing: {file_name}")
    print("=" * 60)

    if not source_file.is_file():
        raise FileNotFoundError(
            f"Evidence file not found: {source_file}"
        )

    print(f"Source: {source_file}")

    # Step 1: Parse evidence
    print("\n[1] Parsing evidence...")

    parsed_data = parser_function(source_file)

    events_count = len(parsed_data["events"])
    errors_count = len(parsed_data["errors"])

    print(f"Parsed events: {events_count}")
    print(f"Parsing errors: {errors_count}")

    # Step 2: Store parsed evidence
    print("\n[2] Storing evidence in database...")

    result = store_linux_logs(
        parsed_data=parsed_data,
        source_file=source_file,
        case_id=CASE_ID
    )

    print(f"Case ID: {result['case_id']}")
    print(f"Evidence ID: {result['evidence_id']}")
    print(f"Events stored: {result['events_stored']}")
    print(f"Parser errors: {result['parser_errors']}")
    print(f"SHA-256: {result['sha256']}")

    if result["already_imported"]:
        print("Status: Evidence already imported (duplicate detected)")
    else:
        print("Status: Successfully stored")

    return result


def main():
    """Run the Linux logs processing pipeline."""

    print("=" * 60)
    print("LINUX LOGS PROCESSING PIPELINE")
    print("=" * 60)

    successful_files = 0
    failed_files = 0
    total_events_parsed = 0
    total_events_stored = 0

    for file_info in PIPELINE_FILES:
        try:
            result = process_linux_evidence(file_info)

            successful_files += 1

            total_events_parsed += (
                result["events_stored"]
                if result["already_imported"]
                else result["events_stored"]
            )

            total_events_stored += result["events_stored"]

        except Exception as error:
            failed_files += 1
            print(f"\nERROR processing {file_info['name']}: {error}")

    print("\n" + "=" * 60)
    print("LINUX PIPELINE SUMMARY")
    print("=" * 60)

    print(f"Successful files: {successful_files}")
    print(f"Failed files: {failed_files}")
    print(f"Total events stored: {total_events_stored}")

    if failed_files == 0:
        print("\nPipeline completed successfully.")
    else:
        print("\nPipeline completed with errors.")


if __name__ == "__main__":
    main()
