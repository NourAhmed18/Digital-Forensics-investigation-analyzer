
import json
from pathlib import Path


def _validate_optional_integer(value, field_name):
    if value is None:
        return

    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"'{field_name}' must be an integer or None")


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


def parse_processes(file_path):
    file_path = Path(file_path)

    with file_path.open("r", encoding="utf-8-sig") as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError("Process JSON root must be a dictionary")

    if data.get("artifact_type") != "processes":
        raise ValueError(
            "Invalid artifact type: expected 'processes'"
        )

    processes = data.get("processes", [])

    if not isinstance(processes, list):
        raise ValueError("'processes' must be a list")

    parsed_processes = []

    for index, process in enumerate(processes):
        if not isinstance(process, dict):
            raise ValueError(
                f"'processes[{index}]' must be a dictionary"
            )

        _validate_optional_integer(process.get("pid"), "pid")
        _validate_optional_integer(process.get("ppid"), "ppid")

        cmdline = process.get("cmdline")

        if isinstance(cmdline, list):
            cmdline = " ".join(
                str(part) for part in cmdline
                if part is not None
            )
        elif cmdline is not None and not isinstance(cmdline, str):
            cmdline = str(cmdline)

        parsed_process = {
            "pid": process.get("pid"),
            "parent_pid": process.get("ppid"),
            "process_name": process.get("name"),
            "executable_path": process.get("exe"),
            "command_line": cmdline,
            "username": process.get("username"),
            "status": process.get("status"),
            "start_time": process.get("create_time_utc"),
            "end_time": None,
            "executable_sha256": process.get("sha256"),
        }

        parsed_processes.append(parsed_process)

    _validate_count(data, "process_count", len(parsed_processes))

    return {
        "metadata": {
            "artifact_type": data.get("artifact_type"),
            "source_tool": data.get("source_tool"),
            "command": data.get("command"),
            "collected_at_utc": data.get("collected_at_utc"),
            "limitations": data.get("limitations"),
            "process_count": data.get("process_count"),
        },
        "processes": parsed_processes,
    }


if __name__ == "__main__":
    sample_file = (
        Path(__file__).resolve().parents[1]
        / "sample_data"
        / "processes_sample.json"
    )

    result = parse_processes(sample_file)

    print("Process Parser executed successfully!")
    print("Processes parsed:", len(result["processes"]))

    print("\nMetadata:")
    print(json.dumps(result["metadata"], indent=2, ensure_ascii=False))

    if result["processes"]:
        print("\nFirst parsed process:")
        print(json.dumps(
            result["processes"][0],
            indent=2,
            ensure_ascii=False
        ))
