from pathlib import Path

import pytest

from parser.linux_logs_parser import (
    parse_linux_system_logs,
    parse_linux_audit_logs,
    parse_systemd_journal,
)


def test_parse_linux_syslog(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "Dec  3 10:20:30 ubuntu sshd[1234]: "
        "Accepted password for user from 192.168.1.10\n",
        encoding="utf-8",
    )

    result = parse_linux_system_logs(log_file)

    assert result["metadata"]["total_parsed"] == 1
    assert result["metadata"]["total_errors"] == 0

    event = result["events"][0]
    assert event["artifact_type"] == "linux_system_log"
    assert event["linux_system_event"]["event_source"] == "sshd"
    assert event["linux_system_event"]["pid"] == "1234"
    assert "Accepted password" in event["linux_system_event"]["message"]
    assert event["timestamp_utc"] is None


def test_parse_unstructured_syslog_line(tmp_path):
    log_file = tmp_path / "syslog"
    log_file.write_text("Unrecognized log entry\n", encoding="utf-8")

    result = parse_linux_system_logs(log_file)

    assert result["metadata"]["total_parsed"] == 1
    assert result["metadata"]["total_errors"] == 0
    assert result["events"][0]["linux_system_event"]["message"] == (
        "Unrecognized log entry"
    )


def test_parse_audit_log(tmp_path):
    log_file = tmp_path / "audit.log"
    log_file.write_text(
        'type=USER_LOGIN msg=audit(1733221230.500:123): '
        'pid=456 uid=1000 acct="beko" exe="/usr/bin/login"\n',
        encoding="utf-8",
    )

    result = parse_linux_audit_logs(log_file)

    assert result["metadata"]["total_parsed"] == 1
    assert result["metadata"]["total_errors"] == 0

    event = result["events"][0]
    system_event = event["linux_system_event"]

    assert event["artifact_type"] == "linux_audit_log"
    assert system_event["event_code"] == "USER_LOGIN"
    assert system_event["audit_serial"] == "123"
    assert system_event["pid"] == "456"
    assert system_event["username"] == "beko"
    assert system_event["process"] == "/usr/bin/login"
    assert event["timestamp_utc"].endswith("+00:00")


def test_invalid_audit_record_is_reported(tmp_path):
    log_file = tmp_path / "audit.log"
    log_file.write_text(
        "This is not a valid audit record\n",
        encoding="utf-8",
    )

    result = parse_linux_audit_logs(log_file)

    assert result["metadata"]["total_parsed"] == 0
    assert result["metadata"]["total_errors"] == 1
    assert result["errors"][0]["line_number"] == 1


def test_parse_systemd_journal(tmp_path):
    journal_file = tmp_path / "systemd-journal.export"
    journal_file.write_text(
        "__REALTIME_TIMESTAMP=1733221230500000\n"
        "_HOSTNAME=ubuntu\n"
        "_COMM=sshd\n"
        "_PID=1234\n"
        "SYSLOG_IDENTIFIER=sshd\n"
        "PRIORITY=6\n"
        "MESSAGE=User logged in\n"
        "_SYSTEMD_UNIT=ssh.service\n"
        "\n",
        encoding="utf-8",
    )

    result = parse_systemd_journal(journal_file)

    assert result["metadata"]["total_parsed"] == 1
    assert result["metadata"]["total_errors"] == 0

    event = result["events"][0]
    system_event = event["linux_system_event"]

    assert event["artifact_type"] == "linux_systemd_journal"
    assert system_event["hostname"] == "ubuntu"
    assert system_event["process"] == "sshd"
    assert system_event["pid"] == "1234"
    assert system_event["event_level"] == "6"
    assert system_event["message"] == "User logged in"
    assert system_event["systemd_unit"] == "ssh.service"
    assert event["timestamp_utc"].endswith("+00:00")


def test_empty_log_file(tmp_path):
    log_file = tmp_path / "empty.log"
    log_file.write_text("", encoding="utf-8")

    result = parse_linux_system_logs(log_file)

    assert result["metadata"]["total_parsed"] == 0
    assert result["metadata"]["total_errors"] == 0
    assert result["events"] == []


@pytest.mark.parametrize(
    "parser",
    [
        parse_linux_system_logs,
        parse_linux_audit_logs,
        parse_systemd_journal,
    ],
)
def test_missing_evidence_file(parser, tmp_path):
    missing_file = tmp_path / "missing.log"

    with pytest.raises(FileNotFoundError):
        parser(missing_file)


def test_invalid_journal_timestamp_is_preserved(tmp_path):
    journal_file = tmp_path / "journal.export"
    journal_file.write_text(
        "__REALTIME_TIMESTAMP=invalid\n"
        "_HOSTNAME=ubuntu\n"
        "MESSAGE=test event\n"
        "\n",
        encoding="utf-8",
    )

    result = parse_systemd_journal(journal_file)

    assert result["metadata"]["total_parsed"] == 1
    assert result["events"][0]["timestamp_utc"] is None
    assert result["events"][0]["original_timestamp"] == "invalid"
