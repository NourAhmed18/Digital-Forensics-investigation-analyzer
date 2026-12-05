
import json
import ipaddress
from pathlib import Path


def _validate_optional_string(value, field_name):
    if value is not None and not isinstance(value, str):
        raise ValueError(f"'{field_name}' must be a string or None")


def _validate_optional_integer(value, field_name):
    if value is None:
        return

    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"'{field_name}' must be an integer or None")


def _validate_port(value, field_name):
    _validate_optional_integer(value, field_name)

    if value is not None and not 0 <= value <= 65535:
        raise ValueError(f"'{field_name}' must be between 0 and 65535")


def _validate_ip(value, field_name):
    if value is None:
        return

    if not isinstance(value, str):
        raise ValueError(f"'{field_name}' must be a string or None")

    try:
        ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError(f"Invalid IP address in '{field_name}': {value}") from exc


def _validate_count(data, field_name, actual_count):
    expected = data.get(field_name)

    if expected is None:
        return

    if (
        isinstance(expected, bool)
        or not isinstance(expected, int)
        or expected < 0
    ):
        raise ValueError(f"'{field_name}' must be a non-negative integer")

    if expected != actual_count:
        raise ValueError(
            f"'{field_name}' mismatch: expected {expected}, "
            f"found {actual_count}"
        )


def parse_network(file_path):
    file_path = Path(file_path)

    with file_path.open("r", encoding="utf-8-sig") as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError("Network JSON root must be a dictionary")

    if data.get("artifact_type") != "network_connections":
        raise ValueError(
            "Invalid artifact type: expected 'network_connections'"
        )

    connections = data.get("connections", [])

    if not isinstance(connections, list):
        raise ValueError("'connections' must be a list")

    parsed_connections = []

    for index, connection in enumerate(connections):
        if not isinstance(connection, dict):
            raise ValueError(
                f"'connections[{index}]' must be a dictionary"
            )

        for field in ("protocol", "status", "process_name"):
            _validate_optional_string(
                connection.get(field), field
            )

        for field in ("local_addr", "remote_addr"):
            _validate_ip(connection.get(field), field)

        for field in ("local_port", "remote_port"):
            _validate_port(connection.get(field), field)

        _validate_optional_integer(connection.get("pid"), "pid")

        is_listening = connection.get("is_listening")
        if not isinstance(is_listening, bool):
            raise ValueError(
                f"'connections[{index}].is_listening' must be a boolean"
            )

        parsed_connections.append({
            "protocol": connection.get("protocol"),
            "local_ip": connection.get("local_addr"),
            "local_port": connection.get("local_port"),
            "remote_ip": connection.get("remote_addr"),
            "remote_port": connection.get("remote_port"),
            "connection_state": connection.get("status"),
            "process_pid": connection.get("pid"),
            "process_name": connection.get("process_name"),
            "is_listening": is_listening,
        })

    listening_count = sum(
        1 for item in parsed_connections
        if item["is_listening"] is True
    )

    _validate_count(data, "connection_count", len(parsed_connections))
    _validate_count(data, "listening_count", listening_count)
    interfaces = data.get("interfaces", {})

   interfaces = data.get("interfaces", {})
        if not isinstance(interfaces, dict):
        raise ValueError("'interfaces' must be a dictionary")
    metadata = {
        "artifact_type": data.get("artifact_type"),
        "source_tool": data.get("source_tool"),
        "command": data.get("command"),
        "collected_at_utc": data.get("collected_at_utc"),
        "collection_error": data.get("collection_error"),
        "interface_collection_error": data.get(
            "interface_collection_error"
        ),
        "limitations": data.get("limitations"),
        "connection_count": data.get("connection_count"),
        "listening_count": data.get("listening_count"),
        "skipped_connection_count": data.get(
            "skipped_connection_count"
        ),
        "interfaces": interfaces,
    }

    return {
        "metadata": metadata,
        "connections": parsed_connections,
    }

if __name__ == "__main__":
    sample_file = (
        Path(__file__).resolve().parents[1]
        / "sample_data"
        / "network_sample.json"
    )

    result = parse_network(sample_file)

    print("Network Parser executed successfully!")
    print("Connections parsed:", len(result["connections"]))

    print("\nMetadata:")
    print(json.dumps(result["metadata"], indent=2, ensure_ascii=False))

    if result["connections"]:
        print("\nFirst parsed connection:")
        print(json.dumps(
            result["connections"][0],
            indent=2,
            ensure_ascii=False
        ))
