import json
from pathlib import Path

import pytest

from parser.memory_parser import parse_memory_acquisition


SAMPLE = Path("sample_data/memory_acquisition_sample.json")


def load_sample():
    with SAMPLE.open("r", encoding="utf-8") as file:
        return json.load(file)


def write_json(tmp_path, data):
    file_path = tmp_path / "memory.json"
    file_path.write_text(json.dumps(data), encoding="utf-8")
    return file_path


def test_parse_valid_memory_sample():
    result = parse_memory_acquisition(SAMPLE)

    assert result["metadata"]["artifact_type"] == "Physical Memory Dump"
    assert result["memory_acquisition"]["file_name"] == "memdump.mem"
    assert result["memory_acquisition"]["acquisition_timestamp_utc"] is None


def test_sha256_is_normalized_to_lowercase(tmp_path):
    data = load_sample()
    data["sha256"] = data["sha256"].upper()

    result = parse_memory_acquisition(write_json(tmp_path, data))

    assert result["memory_acquisition"]["sha256"].islower()


def test_reject_invalid_artifact_type(tmp_path):
    data = load_sample()
    data["artifact_type"] = "Unknown"

    with pytest.raises(ValueError):
        parse_memory_acquisition(write_json(tmp_path, data))


def test_reject_missing_required_string(tmp_path):
    data = load_sample()
    data["file_name"] = ""

    with pytest.raises(ValueError):
        parse_memory_acquisition(write_json(tmp_path, data))


def test_reject_invalid_sha256(tmp_path):
    data = load_sample()
    data["sha256"] = "12345"

    with pytest.raises(ValueError):
        parse_memory_acquisition(write_json(tmp_path, data))


def test_reject_negative_file_size(tmp_path):
    data = load_sample()
    data["file_size_bytes"] = -1

    with pytest.raises(ValueError):
        parse_memory_acquisition(write_json(tmp_path, data))


def test_reject_boolean_file_size(tmp_path):
    data = load_sample()
    data["file_size_bytes"] = True

    with pytest.raises(ValueError):
        parse_memory_acquisition(write_json(tmp_path, data))


def test_reject_invalid_timestamp(tmp_path):
    data = load_sample()
    data["verification_timestamp_utc"] = "not-a-date"

    with pytest.raises(ValueError):
        parse_memory_acquisition(write_json(tmp_path, data))


def test_reject_invalid_limitations(tmp_path):
    data = load_sample()
    data["limitations"] = "not a list"

    with pytest.raises(ValueError):
        parse_memory_acquisition(write_json(tmp_path, data))


def test_reject_non_object_json(tmp_path):
    file_path = tmp_path / "memory.json"
    file_path.write_text('["invalid"]', encoding="utf-8")

    with pytest.raises(ValueError):
        parse_memory_acquisition(file_path)

def test_missing_optional_timestamps_return_none(tmp_path):
    import json
    from parser.memory_parser import parse_memory_acquisition

    sample_path = Path(__file__).resolve().parent.parent / "sample_data" / "memory_acquisition_sample.json"

    with sample_path.open("r", encoding="utf-8") as file:
        data = json.load(file)

    data.pop("acquisition_timestamp_utc", None)
    data.pop("file_last_modified", None)

    test_file = tmp_path / "memory_without_optional_timestamps.json"
    test_file.write_text(json.dumps(data), encoding="utf-8")

    result = parse_memory_acquisition(test_file)

    memory = result["memory_acquisition"]

    assert memory["acquisition_timestamp_utc"] is None
    assert memory["file_last_modified"] is None


def test_null_optional_timestamps_are_allowed(tmp_path):
    import json
    from parser.memory_parser import parse_memory_acquisition

    sample_path = Path(__file__).resolve().parent.parent / "sample_data" / "memory_acquisition_sample.json"

    with sample_path.open("r", encoding="utf-8") as file:
        data = json.load(file)

    data["acquisition_timestamp_utc"] = None
    data["file_last_modified"] = None

    test_file = tmp_path / "memory_with_null_timestamps.json"
    test_file.write_text(json.dumps(data), encoding="utf-8")

    result = parse_memory_acquisition(test_file)

    memory = result["memory_acquisition"]

    assert memory["acquisition_timestamp_utc"] is None
    assert memory["file_last_modified"] is None