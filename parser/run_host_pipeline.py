
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(PROJECT_ROOT / "parser"))

from host_parser import parse_host_info
from database.host_writer import store_host_info


SAMPLE_FILE = (
    PROJECT_ROOT
    / "sample_data"
    / "host_info_sample.json"
)


def main():
    print("Starting Host Information Pipeline...")

    parsed_data = parse_host_info(SAMPLE_FILE)

    print("Host information parsed successfully.")

    result = store_host_info(
        parsed_data,
        source_file=SAMPLE_FILE,
        case_id="HOST-INFO-PIPELINE-TEST"
    )

    print("\nDatabase insertion successful!")
    print(f"Case ID: {result['case_id']}")
    print(f"Evidence ID: {result['evidence_id']}")
    print(f"Artifact ID: {result['artifact_id']}")
    print(f"Host records stored: {result['host_records_stored']}")
    print(f"SHA256: {result['sha256']}")


if __name__ == "__main__":
    main()
