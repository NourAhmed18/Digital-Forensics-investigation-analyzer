
import json
from pathlib import Path
from datetime import datetime


def _validate_string(value, field_name):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(
            f"'{field_name}' must be a non-empty string"
        )


def _validate_timestamp(value, field_name):
    _validate_string(value, field_name)

    try:
        timestamp = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
    except ValueError:
        raise ValueError(
            f"Invalid timestamp in '{field_name}'"
        )

    if timestamp.tzinfo is None:
        raise ValueError(
            f"'{field_name}' must include timezone information"
        )


def parse_host_info(file_path):
    file_path = Path(file_path)

    with file_path.open("r", encoding="utf-8-sig") as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError(
            "Host JSON root must be a dictionary"
        )

    # Validate general metadata
    _validate_string(
        data.get("schema_version"),
        "schema_version"
    )

    _validate_timestamp(
        data.get("collected_at_utc"),
        "collected_at_utc"
    )

    # Validate operating system information
    operating_system = data.get("operating_system")

    if not isinstance(operating_system, dict):
        raise ValueError(
            "'operating_system' must be a dictionary"
        )

    os_fields = [
        "system",
        "release",
        "version",
        "distribution",
        "architecture",
        "python_version",
    ]

    for field in os_fields:
        _validate_string(
            operating_system.get(field),
            f"operating_system.{field}"
        )

    # Validate host information
    _validate_string(data.get("hostname"), "hostname")
    _validate_string(data.get("username"), "username")

    # Validate privilege information
    privilege = data.get("privilege")

    if not isinstance(privilege, dict):
        raise ValueError(
            "'privilege' must be a dictionary"
        )

    is_privileged = privilege.get("is_privileged")

    if not isinstance(is_privileged, bool):
        raise ValueError(
            "'privilege.is_privileged' must be a boolean"
        )

    _validate_string(
        privilege.get("check_method"),
        "privilege.check_method"
    )

    # Validate environment information
    environment = data.get("environment")

    if not isinstance(environment, dict):
        raise ValueError(
            "'environment' must be a dictionary"
        )

    process_id = environment.get("process_id")

    if (
        isinstance(process_id, bool)
        or not isinstance(process_id, int)
        or process_id < 0
    ):
        raise ValueError(
            "'environment.process_id' must be a non-negative integer"
        )

    _validate_string(
        environment.get("working_directory"),
        "environment.working_directory"
    )

    parsed_host = {
        "schema_version": data["schema_version"],
        "collected_at_utc": data["collected_at_utc"],
        "hostname": data["hostname"],
        "username": data["username"],
        "operating_system": operating_system,
        "privilege": privilege,
        "environment": environment,
        "raw_record": data,
    }

    return {
        "metadata": {
            "artifact_type": "host_info",
            "schema_version": data["schema_version"],
            "collected_at_utc": data["collected_at_utc"],
            "hostname": data["hostname"],
            "source_tool": "collector-agent",
        },
        "host_info": parsed_host,
    }


if __name__ == "__main__":
    sample_file = (
        Path(__file__).resolve().parents[1]
        / "sample_data"
        / "host_info_sample.json"
    )

    result = parse_host_info(sample_file)

    print("Host Parser executed successfully!")
    print("Hostname:", result["host_info"]["hostname"])
    print("Username:", result["host_info"]["username"])
    print(
        "OS:",
        result["host_info"]["operating_system"]["system"]
    )
    print(
        "Privilege:",
        result["host_info"]["privilege"]["is_privileged"]
    )
