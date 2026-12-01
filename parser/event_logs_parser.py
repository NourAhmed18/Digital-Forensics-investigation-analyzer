import json
import xml.etree.ElementTree as ET
from pathlib import Path
from datetime import datetime, timezone

from Evtx.Evtx import Evtx


EVENT_NAMESPACE = "http://schemas.microsoft.com/win/2004/08/events/event"
NS = {"e": EVENT_NAMESPACE}


def _find(element, path):
    """Find an XML element using the Event XML namespace."""
    return element.find(path, NS)


def _find_text(element, path):
    """Safely extract element text."""
    result = _find(element, path)
    return result.text.strip() if result is not None and result.text else None


def _extract_system(root):
    """Extract Windows Event System metadata."""
    system = _find(root, "e:System")

    if system is None:
        return {}

    provider = _find(system, "e:Provider")
    event_id = _find(system, "e:EventID")
    time_created = _find(system, "e:TimeCreated")
    security = _find(system, "e:Security")

    return {
        "provider": provider.attrib.get("Name") if provider is not None else None,
        "provider_guid": provider.attrib.get("Guid") if provider is not None else None,
        "event_id": event_id.text.strip() if event_id is not None and event_id.text else None,
        "event_id_qualifiers": event_id.attrib.get("Qualifiers") if event_id is not None else None,
        "level": _find_text(system, "e:Level"),
        "task": _find_text(system, "e:Task"),
        "opcode": _find_text(system, "e:Opcode"),
        "keywords": _find_text(system, "e:Keywords"),
        "timestamp": time_created.attrib.get("SystemTime") if time_created is not None else None,
        "record_id": _find_text(system, "e:EventRecordID"),
        "channel": _find_text(system, "e:Channel"),
        "computer": _find_text(system, "e:Computer"),
        "security_user_id": security.attrib.get("UserID") if security is not None else None,
    }


def _extract_event_data(root):
    """Extract EventData while preserving named and unnamed values."""
    event_data = _find(root, "e:EventData")

    if event_data is None:
        return [], {}

    fields = []
    named_fields = {}

    for item in event_data:
        name = item.attrib.get("Name")
        value = item.text.strip() if item.text else None

        fields.append({
            "name": name,
            "value": value
        })

        if name:
            # Preserve repeated field names rather than silently overwriting.
            if name not in named_fields:
                named_fields[name] = value
            else:
                existing = named_fields[name]

                if not isinstance(existing, list):
                    named_fields[name] = [existing]

                named_fields[name].append(value)

    return fields, named_fields


def _extract_user_data(root):
    """Extract UserData XML as a nested dictionary."""
    user_data = _find(root, "e:UserData")

    if user_data is None:
        return None

    def convert(element):
        result = {
            "tag": element.tag.split("}")[-1],
            "attributes": element.attrib,
            "text": element.text.strip() if element.text and element.text.strip() else None,
            "children": []
        }

        for child in element:
            result["children"].append(convert(child))

        return result

    return convert(user_data)


def _extract_username(system_data, named_fields):
    """Attempt to extract a relevant username from common EventData fields."""

    username_candidates = [
        "SubjectUserName",
        "TargetUserName",
        "UserName",
        "AccountName",
        "user"
    ]

    for field_name in username_candidates:
        value = named_fields.get(field_name)

        if isinstance(value, list):
            value = next((v for v in value if v), None)

        if value and value != "-":
            return value

    security_user_id = system_data.get("security_user_id")

    if security_user_id:
        return security_user_id

    return None


def _normalize_timestamp(timestamp):
    """Convert a timestamp to UTC ISO format when possible."""
    if not timestamp:
        return None

    try:
        parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        return parsed.astimezone(timezone.utc).isoformat()

    except (ValueError, TypeError):
        return None


def _build_message(named_fields, unnamed_fields, user_data):
    """Build a fallback event message from available event context."""
    parts = []

    if named_fields:
        parts.append(json.dumps(named_fields, ensure_ascii=False))

    if unnamed_fields:
        parts.append(
            "Unnamed EventData: "
            + json.dumps(unnamed_fields, ensure_ascii=False)
        )

    if user_data:
        parts.append(
            "UserData: "
            + json.dumps(user_data, ensure_ascii=False)
        )

    return "\n".join(parts) if parts else None


def _parse_event(root, raw_xml, source_file):
    """Normalize a single Windows Event."""
    system_data = _extract_system(root)
    event_fields, named_fields = _extract_event_data(root)
    user_data = _extract_user_data(root)

    unnamed_fields = [
        item["value"]
        for item in event_fields
        if item["name"] is None
    ]

    timestamp = system_data.get("timestamp")
    timestamp_utc = _normalize_timestamp(timestamp)

    username = _extract_username(system_data, named_fields)

    message = _build_message(
        named_fields,
        unnamed_fields,
        user_data
    )

    event_description = (
        f"Windows Event "
        f"{system_data.get('event_id') or 'Unknown'} "
        f"from {system_data.get('provider') or 'Unknown Provider'}"
    )

    raw_record = {
        "source_file": source_file,
        "system": system_data,
        "event_data": event_fields,
        "named_event_data": named_fields,
        "unnamed_event_data": unnamed_fields,
        "user_data": user_data,
        "xml": raw_xml
    }

    return {
        "artifact_type": "windows_event",
        "original_timestamp": timestamp,
        "original_timezone": (
            "UTC"
            if timestamp_utc is not None
            else None
        ),
        "timestamp_utc": timestamp_utc,
        "event_description": event_description,
        "raw_record": raw_record,
        "system_event": {
            "event_source": system_data.get("provider"),
            "event_code": system_data.get("event_id"),
            "event_level": system_data.get("level"),
            "hostname": system_data.get("computer"),
            "username": username,
            "message": message
        }
    }


def parse_evtx_file(file_path):
    """Parse a single EVTX file."""
    file_path = Path(file_path)

    if not file_path.is_file():
        raise FileNotFoundError(f"EVTX file not found: {file_path}")

    if file_path.suffix.lower() != ".evtx":
        raise ValueError("Input file must have an .evtx extension.")

    events = []
    errors = []

    with Evtx(str(file_path)) as log:
        for index, record in enumerate(log.records(), start=1):
            try:
                raw_xml = record.xml()
                root = ET.fromstring(raw_xml)

                parsed_event = _parse_event(
                    root=root,
                    raw_xml=raw_xml,
                    source_file=file_path.name
                )

                events.append(parsed_event)

            except Exception as error:
                errors.append({
                    "record_index": index,
                    "error": str(error)
                })

    return {
        "metadata": {
            "source_file": file_path.name,
            "total_parsed": len(events),
            "total_errors": len(errors)
        },
        "events": events,
        "errors": errors
    }


def parse_evtx_directory(directory_path):
    """Parse all EVTX files in a directory."""
    directory_path = Path(directory_path)

    if not directory_path.is_dir():
        raise NotADirectoryError(
            f"Directory not found: {directory_path}"
        )

    files = sorted(directory_path.glob("*.evtx"))

    if not files:
        raise FileNotFoundError(
            f"No EVTX files found in: {directory_path}"
        )

    results = []

    for file_path in files:
        results.append(parse_evtx_file(file_path))

    total_parsed = sum(
        result["metadata"]["total_parsed"]
        for result in results
    )

    total_errors = sum(
        result["metadata"]["total_errors"]
        for result in results
    )

    return {
        "metadata": {
            "files_processed": len(results),
            "total_parsed": total_parsed,
            "total_errors": total_errors
        },
        "files": results
    }