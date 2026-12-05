
import re
from pathlib import Path

from parser.timeutils import to_utc, unix_us_to_utc

MAX_ROWS = 100000

SYSLOG_PATTERN = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}) "
    r"(?P<hostname>\S+) "
    r"(?P<process>[\w./@-]+)(?:\[(?P<pid>\d+)\])?: "
    r"(?P<message>.*)$"
)

AUDIT_PATTERN = re.compile(
    r"^type=(?P<event_type>\S+)\s+msg=audit\("
    r"(?P<timestamp>\d+(?:\.\d+)?):(?P<serial>\d+)\):?\s*(?P<fields>.*)$"
)


def _read_text(path):
    path = Path(path)

    if not path.is_file():
        raise FileNotFoundError(f"Log file not found: {path}")

    # utf-8-sig handles UTF-8 files with or without BOM
    return path.read_text(
        encoding="utf-8-sig",
        errors="replace"
    ).splitlines()


def _base_record(artifact_type, original_timestamp, timestamp_utc,
                 description, source_file, raw_record, event):
    return {
        "artifact_type": artifact_type,
        "original_timestamp": original_timestamp,
        "original_timezone": "UTC" if timestamp_utc else None,
        "timestamp_utc": timestamp_utc,
        "event_description": description,
        "raw_record": {
            "source_file": source_file,
            "content": raw_record
        },
        "linux_system_event": event
    }


def _parse_key_value_fields(text):
    fields = {}

    for match in re.finditer(r'(\w+)=(".*?"|\S+)', text):
        key, value = match.groups()

        if value.startswith('"') and value.endswith('"'):
            value = value[1:-1]

        if key in fields:
            if not isinstance(fields[key], list):
                fields[key] = [fields[key]]
            fields[key].append(value)
        else:
            fields[key] = value

    return fields


def parse_linux_system_logs(file_path):
    """Parse traditional Linux syslog-style files."""
    lines = _read_text(file_path)
    records = []
    errors = []

    for index, line in enumerate(lines[:MAX_ROWS], start=1):
        if not line.strip():
            continue

        try:
            match = SYSLOG_PATTERN.match(line)

            if not match:
                records.append(_base_record(
                    "linux_system_log",
                    None,
                    None,
                    "Unstructured Linux system log entry",
                    Path(file_path).name,
                    line,
                    {
                        "event_source": None,
                        "event_code": None,
                        "event_level": None,
                        "hostname": None,
                        "username": None,
                        "process": None,
                        "pid": None,
                        "message": line
                    }
                ))
                continue

            data = match.groupdict()

            records.append(_base_record(
                "linux_system_log",
                data["timestamp"],
                None,
                f"Linux log from {data['process']}",
                Path(file_path).name,
                line,
                {
                    "event_source": data["process"],
                    "event_code": None,
                    "event_level": None,
                    "hostname": data["hostname"],
                    "username": None,
                    "process": data["process"],
                    "pid": data["pid"],
                    "message": data["message"]
                }
            ))

        except Exception as error:
            errors.append({
                "line_number": index,
                "error": str(error)
            })

    return {
        "metadata": {
            "source_file": Path(file_path).name,
            "total_parsed": len(records),
            "total_errors": len(errors)
        },
        "events": records,
        "errors": errors
    }


def parse_linux_audit_logs(file_path):
    """Parse Linux auditd log entries."""
    lines = _read_text(file_path)
    records = []
    errors = []

    for index, line in enumerate(lines[:MAX_ROWS], start=1):
        if not line.strip():
            continue

        try:
            match = AUDIT_PATTERN.match(line)

            if not match:
                errors.append({
                    "line_number": index,
                    "error": "Invalid audit log format"
                })
                continue

            data = match.groupdict()
            timestamp_value = float(data["timestamp"])

            from datetime import datetime, timezone

            timestamp_utc = datetime.fromtimestamp(
                timestamp_value,
                tz=timezone.utc
            ).isoformat(timespec="microseconds")

            fields = _parse_key_value_fields(data["fields"])

            records.append(_base_record(
                "linux_audit_log",
                data["timestamp"],
                timestamp_utc,
                f"Linux audit event: {data['event_type']}",
                Path(file_path).name,
                line,
                {
                    "event_source": "auditd",
                    "event_code": data["event_type"],
                    "event_level": None,
                    "hostname": fields.get("hostname"),
                    "username": (
                        fields.get("acct")
                        or fields.get("auid")
                        or fields.get("uid")
                    ),
                    "process": fields.get("comm") or fields.get("exe"),
                    "pid": fields.get("pid"),
                    "message": line,
                    "audit_serial": data["serial"],
                    "audit_fields": fields
                }
            ))

        except (ValueError, OverflowError, OSError) as error:
            errors.append({
                "line_number": index,
                "error": str(error)
            })

    return {
        "metadata": {
            "source_file": Path(file_path).name,
            "total_parsed": len(records),
            "total_errors": len(errors)
        },
        "events": records,
        "errors": errors
    }


def parse_systemd_journal(file_path):
    """Parse systemd journal export format."""
    lines = _read_text(file_path)
    records = []
    errors = []
    entries = []
    current_entry = {}

    for line in lines:
        if line == "":
            if current_entry:
                entries.append(current_entry)
                current_entry = {}
            continue

        if "=" in line:
            key, value = line.split("=", 1)
            current_entry.setdefault(key, []).append(value)

    if current_entry:
        entries.append(current_entry)

    for index, entry in enumerate(entries[:MAX_ROWS], start=1):
        try:
            def get_value(key):
                values = entry.get(key)
                return values[-1] if values else None

            original_timestamp = get_value("__REALTIME_TIMESTAMP")
            timestamp_utc = unix_us_to_utc(original_timestamp)

            message = get_value("MESSAGE")

            records.append(_base_record(
                "linux_systemd_journal",
                original_timestamp,
                timestamp_utc,
                "Systemd journal event",
                Path(file_path).name,
                entry,
                {
                    "event_source": (
                        get_value("SYSLOG_IDENTIFIER")
                        or get_value("_COMM")
                    ),
                    "event_code": get_value("MESSAGE_ID"),
                    "event_level": get_value("PRIORITY"),
                    "hostname": get_value("_HOSTNAME"),
                    "username": get_value("_UID"),
                    "process": get_value("_COMM"),
                    "pid": get_value("_PID"),
                    "message": message,
                    "systemd_unit": get_value("_SYSTEMD_UNIT")
                }
            ))

        except (ValueError, TypeError, OverflowError) as error:
            errors.append({
                "entry_number": index,
                "error": str(error)
            })

    return {
        "metadata": {
            "source_file": Path(file_path).name,
            "total_parsed": len(records),
            "total_errors": len(errors)
        },
        "events": records,
        "errors": errors
    }
