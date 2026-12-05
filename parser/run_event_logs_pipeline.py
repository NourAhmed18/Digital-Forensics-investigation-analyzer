
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "parser"))

from event_logs_parser import parse_evtx_file
from database.event_logs_writer import store_event_logs


SAMPLE_DIRECTORY = (
    PROJECT_ROOT
    / "sample_data"
    / "event_logs"
)


def main():
    print("Starting Windows Event Logs Pipeline...")

    evtx_files = sorted(SAMPLE_DIRECTORY.glob("*.evtx"))

    if not evtx_files:
        raise FileNotFoundError(
            f"No EVTX files found in: {SAMPLE_DIRECTORY}"
        )

    for source_file in evtx_files:

        print(f"\nProcessing: {source_file.name}")

        parsed_data = parse_evtx_file(source_file)

        print("Parsing completed.")
        print(
            "Parsed events:",
            parsed_data["metadata"]["total_parsed"]
        )
        print(
            "Parser errors:",
            parsed_data["metadata"]["total_errors"]
        )

        result = store_event_logs(
            parsed_data,
            source_file,
            case_id=f"EVENT-LOGS-{source_file.stem.upper()}-PIPELINE"
        )

        print("Database insertion successful!")
        print("Case ID:", result["case_id"])
        print("Evidence ID:", result["evidence_id"])
        print("Events stored:", result["events_stored"])
        print("Parser errors:", result["parser_errors"])
        print("SHA256:", result["sha256"])

    print("\nWindows Event Logs Pipeline completed.")


if __name__ == "__main__":
    main()
