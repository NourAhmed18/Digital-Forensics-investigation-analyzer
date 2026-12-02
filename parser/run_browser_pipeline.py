import argparse
import sqlite3
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from parser.artifacts.browser import parse_chromium, parse_firefox
from parser.database import browser_writer
from parser.database.db import DATABASE_PATH


def main():
    parser = argparse.ArgumentParser(
        description="Browser Forensics Pipeline"
    )

    parser.add_argument("--evidence", required=True)
    parser.add_argument(
        "--browser",
        required=True,
        choices=["chrome", "edge", "firefox"]
    )
    parser.add_argument("--profile", default="Default")
    parser.add_argument("--case-id", required=True)
    parser.add_argument("--database", default=str(DATABASE_PATH))
    parser.add_argument("--json-output", default=None)

    args = parser.parse_args()

    source_file = Path(args.evidence).resolve()
    database_path = Path(args.database).resolve()

    if not source_file.is_file():
        raise FileNotFoundError(
            f"Evidence file not found: {source_file}"
        )

    database_path.parent.mkdir(parents=True, exist_ok=True)

    def get_database_connection():
        connection = sqlite3.connect(database_path)
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    browser_writer.get_connection = get_database_connection

    print("Starting Browser Pipeline...")
    print(f"Browser: {args.browser}")
    print(f"Profile: {args.profile}")
    print(f"Evidence: {source_file}")
    print(f"Database: {database_path}")

    if args.browser in ("chrome", "edge"):
        records = parse_chromium(source_file)
    else:
        records = parse_firefox(source_file)

    print(f"\nParsing completed. Records found: {len(records)}")

    result = browser_writer.store_browser_records(
        records=records,
        source_file=source_file,
        browser_name=args.browser,
        profile_name=args.profile,
        case_id=args.case_id
    )

    print("\nDatabase insertion completed!")
    print(f"Case ID: {result['case_id']}")
    print(f"Evidence ID: {result['evidence_id']}")
    print(f"Records stored: {result['records_stored']}")
    print(f"Already imported: {result['already_imported']}")
    print(f"SHA256: {result['sha256']}")

    json_output = (
        Path(args.json_output)
        if args.json_output
        else PROJECT_ROOT / "output" / "browser" /
        args.case_id / f"{args.browser}_{args.profile}.json"
    )

    export_result = browser_writer.export_browser_json(
        records=records,
        output_path=json_output,
        browser_name=args.browser,
        profile_name=args.profile,
        source_file=source_file,
        case_id=args.case_id
    )

    print("\nJSON export completed!")
    print(f"JSON path: {export_result['json_path']}")
    print(f"Records exported: {export_result['records_exported']}")

    print("\nBrowser Pipeline completed successfully.")


if __name__ == "__main__":
    main()
