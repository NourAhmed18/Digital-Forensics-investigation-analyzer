
import json
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PARSER_DIR = PROJECT_ROOT / "parser"

sys.path.insert(0, str(PARSER_DIR))

from host_parser import parse_host_info


def create_valid_host_data():
    return {
        "schema_version": "1.0",
        "collected_at_utc": "2026-12-02T10:00:00Z",
        "hostname": "TEST-PC",
        "username": "test_user",
        "operating_system": {
            "system": "Windows",
            "release": "11",
            "version": "10.0.22631",
            "distribution": "Windows 11",
            "architecture": "64bit",
            "python_version": "3.12.0"
        },
        "privilege": {
            "is_privileged": True,
            "check_method": "administrator_check"
        },
        "environment": {
            "process_id": 1234,
            "working_directory": "C:\\Users\\test_user"
        }
    }


def create_json_file(tmp_path, data):
    file_path = tmp_path / "host_info.json"

    file_path.write_text(
        json.dumps(data),
        encoding="utf-8"
    )

    return file_path


def test_parse_valid_host_info(tmp_path):

    data = create_valid_host_data()
    source_file = create_json_file(tmp_path, data)

    result = parse_host_info(source_file)

    assert result["metadata"]["artifact_type"] == "host_info"
    assert result["host_info"]["hostname"] == "TEST-PC"
    assert result["host_info"]["username"] == "test_user"
    assert result["host_info"]["operating_system"]["system"] == "Windows"


def test_metadata_fields():

    data = create_valid_host_data()

    source_file = Path("temp_host_test.json")
    source_file.write_text(
        json.dumps(data),
        encoding="utf-8"
    )

    try:
        result = parse_host_info(source_file)

        assert result["metadata"]["schema_version"] == "1.0"
        assert result["metadata"]["hostname"] == "TEST-PC"
        assert result["metadata"]["source_tool"] == "collector-agent"

    finally:
        source_file.unlink(missing_ok=True)


def test_raw_record_preserved(tmp_path):

    data = create_valid_host_data()
    source_file = create_json_file(tmp_path, data)

    result = parse_host_info(source_file)

    assert result["host_info"]["raw_record"] == data


def test_invalid_root_type_raises_error(tmp_path):

    source_file = create_json_file(tmp_path, ["invalid"])

    with pytest.raises(ValueError, match="root must be a dictionary"):
        parse_host_info(source_file)


def test_missing_timezone_raises_error(tmp_path):

    data = create_valid_host_data()
    data["collected_at_utc"] = "2026-12-02T10:00:00"

    source_file = create_json_file(tmp_path, data)

    with pytest.raises(ValueError, match="timezone"):
        parse_host_info(source_file)


def test_invalid_privilege_type_raises_error(tmp_path):

    data = create_valid_host_data()
    data["privilege"]["is_privileged"] = "True"

    source_file = create_json_file(tmp_path, data)

    with pytest.raises(ValueError, match="must be a boolean"):
        parse_host_info(source_file)


def test_invalid_process_id_raises_error(tmp_path):

    data = create_valid_host_data()
    data["environment"]["process_id"] = -1

    source_file = create_json_file(tmp_path, data)

    with pytest.raises(ValueError, match="non-negative integer"):
        parse_host_info(source_file)


def test_missing_file_raises_error(tmp_path):

    missing_file = tmp_path / "missing_host.json"

    with pytest.raises(FileNotFoundError):
        parse_host_info(missing_file)
