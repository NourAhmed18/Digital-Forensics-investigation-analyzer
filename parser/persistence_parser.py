
import json
from pathlib import Path


def _validate_record_list(records, field_name):
    """Validate that an artifact collection is a list of dictionaries."""

    if not isinstance(records, list):
        raise ValueError(f"'{field_name}' must be a list")

    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise ValueError(
                f"'{field_name}[{index}]' must be a dictionary"
            )


def _validate_count(metadata, field_name, actual_count):
    """Validate metadata count when the source provides one."""

    expected_count = metadata.get(field_name)

    if expected_count is None:
        return

    if (
        isinstance(expected_count, bool)
        or not isinstance(expected_count, int)
        or expected_count < 0
    ):
        raise ValueError(
            f"'{field_name}' must be a non-negative integer"
        )

    if expected_count != actual_count:
        raise ValueError(
            f"'{field_name}' mismatch: "
            f"expected {expected_count}, found {actual_count}"
        )


def parse_persistence_file(file_path):
    file_path = Path(file_path)

    with file_path.open("r", encoding="utf-8-sig") as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError("Persistence JSON root must be a dictionary")

    if data.get("artifact_type") != "persistence_artifacts":
        raise ValueError(
            "Invalid artifact type: expected 'persistence_artifacts'"
        )

    registry_entries = data.get("registry_entries", [])
    startup_items = data.get("startup_items", [])

    _validate_record_list(registry_entries, "registry_entries")
    _validate_record_list(startup_items, "startup_items")

    _validate_count(
        data,
        "registry_entry_count",
        len(registry_entries)
    )

    _validate_count(
        data,
        "startup_item_count",
        len(startup_items)
    )

    parsed_artifacts = []

    # Parse Registry Entries
    for entry in registry_entries:
        parsed_artifacts.append({
            "artifact_type": "persistence",
            "persistence_type": "registry",

            "hive": entry.get("hive"),
            "registry_path": entry.get("registry_path"),
            "registry_view": entry.get("registry_view"),
            "entry_name": entry.get("entry_name"),
            "entry_value": entry.get("entry_value"),
            "value_type": entry.get("value_type"),

            "scope": None,
            "startup_folder": None,
            "startup_path": None,
            "startup_name": None,
            "is_directory": None,
            "classification": None,
            "size_bytes": None,
            "modified_at_utc": None,

            "timestamp": entry.get("collected_at_utc"),
            "raw_record": entry,
        })

    # Parse Startup Items
    for item in startup_items:
        parsed_artifacts.append({
            "artifact_type": "persistence",
            "persistence_type": "startup",

            "hive": None,
            "registry_path": None,
            "registry_view": None,
            "entry_name": None,
            "entry_value": None,
            "value_type": None,

            "scope": item.get("scope"),
            "startup_folder": item.get("startup_folder"),
            "startup_path": item.get("path"),
            "startup_name": item.get("name"),
            "is_directory": item.get("is_directory"),
            "classification": item.get("classification"),
            "size_bytes": item.get("size_bytes"),
            "modified_at_utc": item.get("modified_at_utc"),

            "timestamp": item.get("collected_at_utc"),
            "raw_record": item,
        })

    metadata = {
        "artifact_type": data.get("artifact_type"),
        "source_tool": data.get("source_tool"),
        "command": data.get("command"),
        "collected_at_utc": data.get("collected_at_utc"),
        "completed_at_utc": data.get("completed_at_utc"),
        "registry_entry_count": data.get("registry_entry_count"),
        "startup_item_count": data.get("startup_item_count"),
        "errors": data.get("errors"),
        "limitations": data.get("limitations"),
    }

    return {
        "metadata": metadata,
        "artifacts": parsed_artifacts,
    }
