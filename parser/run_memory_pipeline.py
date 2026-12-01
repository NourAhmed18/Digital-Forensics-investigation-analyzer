
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(PROJECT_ROOT / "parser"))

from memory_parser import parse_memory_acquisition
from database.memory_writer import store_memory_acquisition


SAMPLE_FILE = (
    PROJECT_ROOT
    / "sample_data"
    / "memory_acquisition_sample.json"
)


def main():
    print("Starting Memory Acquisition Pipeline...")

    parsed_data = parse_memory_acquisition(SAMPLE_FILE)

    print("Memory acquisition metadata parsed successfully.")

    result = store_memory_acquisition(
        parsed_data,
        source_file=SAMPLE_FILE
    )

    print("\nDatabase insertion successful!")
    print(f"Case ID: {result['case_id']}")
    print(f"Evidence ID: {result['evidence_id']}")
    print(f"Artifact ID: {result['artifact_id']}")
    print(
        f"Memory records stored: "
        f"{result['memory_records_stored']}"
    )


if __name__ == "__main__":
    main()
