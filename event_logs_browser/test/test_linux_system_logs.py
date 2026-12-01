
import tempfile
from pathlib import Path
from event_logs_browser.linux.system_logs import get_linux_system_info
from unittest.mock import patch
from event_logs_browser.linux.system_logs import collect_linux_system_logs

from event_logs_browser.linux.system_logs import (
    discover_system_log_files,
    discover_audit_log_files
)


with tempfile.TemporaryDirectory() as temp_dir:
    temp = Path(temp_dir)

    log_directory = temp / "var" / "log"
    audit_directory = log_directory / "audit"

    audit_directory.mkdir(parents=True)

    # Create sample system log files
    (log_directory / "auth.log").write_text(
        "Sample authentication log",
        encoding="utf-8"
    )

    (log_directory / "syslog.1").write_text(
        "Sample system log",
        encoding="utf-8"
    )

    (log_directory / "ignore.txt").write_text(
        "This file should not be collected",
        encoding="utf-8"
    )

    # Create sample audit logs
    (audit_directory / "audit.log").write_text(
        "Sample audit log",
        encoding="utf-8"
    )

    (audit_directory / "audit.log.1").write_text(
        "Rotated audit log",
        encoding="utf-8"
    )

    # Discover log files
    discovered_files = discover_system_log_files(
        log_directory=str(log_directory),
        audit_config_path=str(temp / "missing_auditd.conf")
    )

    discovered_names = {
        file.name for file in discovered_files
    }

    expected_names = {
        "auth.log",
        "syslog.1",
        "audit.log",
        "audit.log.1"
    }

    print("Discovered files:", sorted(discovered_names))

    assert discovered_names == expected_names
    assert "ignore.txt" not in discovered_names

    print("Test passed: Linux log discovery works correctly.")



import json

from event_logs_browser.linux.system_logs import (
    collect_system_log_files
)


with tempfile.TemporaryDirectory() as temp_dir:
    temp = Path(temp_dir)

    log_directory = temp / "var" / "log"
    audit_directory = log_directory / "audit"
    case_directory = temp / "case_001"

    audit_directory.mkdir(parents=True)

    # Create sample log files
    (log_directory / "auth.log").write_text(
        "Authentication event sample",
        encoding="utf-8"
    )

    (log_directory / "syslog").write_text(
        "System event sample",
        encoding="utf-8"
    )

    (audit_directory / "audit.log").write_text(
        "Audit event sample",
        encoding="utf-8"
    )

    # Collect system log files
    result = collect_system_log_files(
        case_directory=str(case_directory),
        log_directory=str(log_directory),
        audit_config_path=str(temp / "missing_auditd.conf")
    )

    print("Collection result:", result)

    assert result["discovered_count"] == 3
    assert result["collected_count"] == 3
    assert result["failed_count"] == 0

    # Verify copied evidence
    for artifact in result["artifacts"]:
        collected_file = Path(artifact["collected_path"])

        assert collected_file.is_file()
        assert artifact["integrity_verified"] is True

    # Verify metadata file
    metadata_file = (
        case_directory
        / "linux_logs"
        / "metadata"
        / "auth.log.json"
    )

    assert metadata_file.is_file()

    metadata = json.loads(
        metadata_file.read_text(encoding="utf-8")
    )

    assert metadata["artifact_type"] == "linux_system_log"
    assert metadata["integrity_verified"] is True
    assert metadata["sha256"]

    print("Test passed: Evidence collection and metadata work correctly.")



from unittest.mock import patch

from event_logs_browser.linux.system_logs import (
    check_available_disk_space
)


with tempfile.TemporaryDirectory() as temp_dir:

    # Simulate enough available disk space
    with patch(
        "event_logs_browser.linux.system_logs.shutil.disk_usage"
    ) as mock_disk_usage:

        mock_disk_usage.return_value = type(
            "DiskUsage",
            (),
            {
                "total": 1000000000,
                "used": 400000000,
                "free": 600000000
            }
        )()

        result = check_available_disk_space(
            output_directory=temp_dir,
            required_space_bytes=500000000
        )

        print("Enough space result:", result)

        assert result["enough_space"] is True

    # Simulate insufficient disk space
    with patch(
        "event_logs_browser.linux.system_logs.shutil.disk_usage"
    ) as mock_disk_usage:

        mock_disk_usage.return_value = type(
            "DiskUsage",
            (),
            {
                "total": 1000000000,
                "used": 900000000,
                "free": 100000000
            }
        )()

        result = check_available_disk_space(
            output_directory=temp_dir,
            required_space_bytes=500000000
        )

        print("Insufficient space result:", result)

        assert result["enough_space"] is False

print("Test passed: Disk space checks work correctly.")




from event_logs_browser.linux.system_logs import (
    estimate_journal_size
)


with patch(
    "event_logs_browser.linux.system_logs.subprocess.run"
) as mock_run:

    mock_run.return_value = type(
        "CommandResult",
        (),
        {
            "returncode": 0,
            "stdout": (
                "Archived and active journals take up "
                "100.0M in the file system."
            ),
            "stderr": ""
        }
    )()

    result = estimate_journal_size()

    print("Journal size estimate:", result)

    assert result["status"] == "success"
    assert result["estimated_size_bytes"] == 100 * 1024 * 1024
    assert result["required_space_bytes"] == int(
        100 * 1024 * 1024 * 1.5
    )

print("Test passed: Journal size estimation works correctly.")




# Test journal size estimation when journalctl fails
with patch(
    "event_logs_browser.linux.system_logs.subprocess.run"
) as mock_run:

    mock_run.return_value = type(
        "CommandResult",
        (),
        {
            "returncode": 1,
            "stdout": "",
            "stderr": "Permission denied"
        }
    )()

    result = estimate_journal_size()

    print("Journal estimation failure:", result)

    assert result["status"] == "failed"
    assert "Permission denied" in result["error"]


# Test journal size estimation with unexpected output
with patch(
    "event_logs_browser.linux.system_logs.subprocess.run"
) as mock_run:

    mock_run.return_value = type(
        "CommandResult",
        (),
        {
            "returncode": 0,
            "stdout": "Unexpected journal output",
            "stderr": ""
        }
    )()

    result = estimate_journal_size()

    print("Invalid journal output:", result)

    assert result["status"] == "failed"


print("Test passed: Journal estimation failure handling works.")





from event_logs_browser.linux.system_logs import (
    collect_systemd_journal
)


with tempfile.TemporaryDirectory() as temp_dir:

    with patch(
        "event_logs_browser.linux.system_logs.shutil.which",
        return_value="/usr/bin/journalctl"
    ), patch(
        "event_logs_browser.linux.system_logs.estimate_journal_size",
        return_value={
            "status": "success",
            "estimated_size_bytes": 1024,
            "required_space_bytes": 1536
        }
    ), patch(
        "event_logs_browser.linux.system_logs.check_available_disk_space",
        return_value={
            "output_directory": temp_dir,
            "available_space_bytes": 1000000,
            "required_space_bytes": 1536,
            "enough_space": True
        }
    ), patch(
        "event_logs_browser.linux.system_logs.subprocess.run"
    ) as mock_run:

        def fake_journal_export(command, **kwargs):
            kwargs["stdout"].write(
                b"__CURSOR=test-cursor\n"
                b"_HOSTNAME=test-host\n"
                b"\n"
            )

            return type(
                "CommandResult",
                (),
                {
                    "returncode": 0,
                    "stderr": ""
                }
            )()

        mock_run.side_effect = fake_journal_export

        result = collect_systemd_journal(
            case_directory=temp_dir
        )

        print("Journal collection result:", result)

        assert result["status"] == "success"

        collected_file = Path(result["collected_path"])

        assert collected_file.is_file()
        assert collected_file.stat().st_size > 0

        assert result["sha256"]

        metadata_file = Path(result["metadata_path"])

        assert metadata_file.is_file()

        metadata = json.loads(
            metadata_file.read_text(encoding="utf-8")
        )

        assert metadata["artifact_type"] == "linux_systemd_journal"
        assert metadata["sha256"] == result["sha256"]

print("Test passed: Systemd Journal export works correctly.")



with tempfile.TemporaryDirectory() as temp_dir:

    with patch(
        "event_logs_browser.linux.system_logs.shutil.which",
        return_value=None
    ):

        result = collect_systemd_journal(
            case_directory=temp_dir
        )

        print("Journalctl unavailable result:", result)

        assert result["status"] == "unavailable"
        assert "journalctl" in result["error"]

print("Test passed: Missing journalctl is handled correctly.")



with tempfile.TemporaryDirectory() as temp_dir:

    with patch(
        "event_logs_browser.linux.system_logs.shutil.which",
        return_value="/usr/bin/journalctl"
    ), patch(
        "event_logs_browser.linux.system_logs.estimate_journal_size",
        return_value={
            "status": "success",
            "estimated_size_bytes": 1024,
            "required_space_bytes": 1536
        }
    ), patch(
        "event_logs_browser.linux.system_logs.check_available_disk_space",
        return_value={
            "output_directory": temp_dir,
            "available_space_bytes": 100,
            "required_space_bytes": 1536,
            "enough_space": False
        }
    ), patch(
        "event_logs_browser.linux.system_logs.subprocess.run"
    ) as mock_run:

        result = collect_systemd_journal(
            case_directory=temp_dir
        )

        print("Insufficient journal space:", result)

        assert result["status"] == "insufficient_disk_space"

        # journalctl must not execute
        mock_run.assert_not_called()

print("Test passed: Insufficient disk space is handled correctly.")




with tempfile.TemporaryDirectory() as temp_dir:

    with patch(
        "event_logs_browser.linux.system_logs.shutil.which",
        return_value="/usr/bin/journalctl"
    ), patch(
        "event_logs_browser.linux.system_logs.estimate_journal_size",
        return_value={
            "status": "success",
            "estimated_size_bytes": 1024,
            "required_space_bytes": 1536
        }
    ), patch(
        "event_logs_browser.linux.system_logs.check_available_disk_space",
        return_value={
            "output_directory": temp_dir,
            "available_space_bytes": 1000000,
            "required_space_bytes": 1536,
            "enough_space": True
        }
    ), patch(
        "event_logs_browser.linux.system_logs.subprocess.run"
    ) as mock_run:

        def failed_export(command, **kwargs):
            kwargs["stdout"].write(b"INCOMPLETE DATA")

            return type(
                "CommandResult",
                (),
                {
                    "returncode": 1,
                    "stderr": "Journal export failed"
                }
            )()

        mock_run.side_effect = failed_export

        result = collect_systemd_journal(
            case_directory=temp_dir
        )

        print("Journal export failure:", result)

        assert result["status"] == "failed"

        output_file = (
            Path(temp_dir)
            / "linux_logs"
            / "journal"
            / "systemd-journal.export"
        )

        assert not output_file.exists()

print("Test passed: Failed journal exports are cleaned up.")



with tempfile.TemporaryDirectory() as temp_dir:

    journal_directory = (
        Path(temp_dir)
        / "linux_logs"
        / "journal"
    )

    journal_directory.mkdir(parents=True)

    existing_file = (
        journal_directory
        / "systemd-journal.export"
    )

    existing_file.write_bytes(b"ORIGINAL EVIDENCE")

    original_content = existing_file.read_bytes()

    with patch(
        "event_logs_browser.linux.system_logs.shutil.which",
        return_value="/usr/bin/journalctl"
    ):

        try:
            collect_systemd_journal(
                case_directory=temp_dir,
                required_space_bytes=100
            )

            raise AssertionError(
                "Expected FileExistsError was not raised."
            )

        except FileExistsError:
            print("Existing evidence was protected.")

    assert existing_file.read_bytes() == original_content

print("Test passed: Existing evidence is never overwritten.")


with tempfile.TemporaryDirectory() as temp_dir:

    with patch(
        "event_logs_browser.linux.system_logs.shutil.which",
        return_value="/usr/bin/journalctl"
    ), patch(
        "event_logs_browser.linux.system_logs.estimate_journal_size",
        return_value={
            "status": "success",
            "estimated_size_bytes": 100,
            "required_space_bytes": 100
        }
    ), patch(
        "event_logs_browser.linux.system_logs.check_available_disk_space",
        return_value={
            "output_directory": temp_dir,
            "available_space_bytes": 1000,
            "required_space_bytes": 100,
            "enough_space": True
        }
    ), patch(
        "event_logs_browser.linux.system_logs.subprocess.run"
    ) as mock_run:

        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""
        mock_run.return_value.stdout = ""

        result = collect_systemd_journal(
            case_directory=temp_dir,
            required_space_bytes=100
        )

    print("Empty journal result:", result)

    assert result["status"] == "empty"

    export_file = (
        Path(temp_dir)
        / "linux_logs"
        / "journal"
        / "systemd-journal.export"
    )

    assert not export_file.exists()

print("Test passed: Empty journal exports are handled correctly.")



# Test filtered journal export without required space
with tempfile.TemporaryDirectory() as temp_dir:

    with patch(
        "event_logs_browser.linux.system_logs.shutil.which",
        return_value="/usr/bin/journalctl"
    ), patch(
        "event_logs_browser.linux.system_logs.estimate_journal_size"
    ) as mock_estimate, patch(
        "event_logs_browser.linux.system_logs.check_available_disk_space"
    ) as mock_disk_check, patch(
        "event_logs_browser.linux.system_logs.subprocess.run"
    ) as mock_run:

        result = collect_systemd_journal(
            case_directory=temp_dir,
            since="1 hour ago"
        )

        print("Filtered export without required space:", result)

        assert result["status"] == "required_space_not_specified"

        assert "required_space_bytes" in result["error"]

        mock_estimate.assert_not_called()
        mock_disk_check.assert_not_called()
        mock_run.assert_not_called()

print(
    "Test passed: Filtered journal export requires "
    "an explicit disk-space value."
)


with tempfile.TemporaryDirectory() as temp_dir:

    with patch(
        "event_logs_browser.linux.system_logs.shutil.which",
        return_value="/usr/bin/journalctl"
    ), patch(
        "event_logs_browser.linux.system_logs.subprocess.run"
    ) as mock_run:

        mock_run.return_value.returncode = 0
        mock_run.return_value.stderr = ""

        mock_run.return_value.stdout = "MESSAGE=test\n"

        result = collect_systemd_journal(
            case_directory=temp_dir,
            since="2026-12-01 20:20:00",
            until="2026-12-01 20:25:00",
            required_space_bytes=100
        )

        command = mock_run.call_args[0][0]

        print("Journal command:", command)
        print("Time-filter result:", result)

        assert "--since" in command
        assert "2026-12-01 20:20:00" in command

        assert "--until" in command
        assert "2026-12-01 20:25:00" in command

print("Test passed: Journal time filters are applied correctly.")



# Test Linux system information

system_info = get_linux_system_info()

print("Linux system information:", system_info)

assert system_info["operating_system"] == "Linux"
assert system_info["hostname"]
assert system_info["kernel_release"]
assert system_info["architecture"]
assert system_info["python_version"]
assert system_info["detection_timestamp_utc"]

print("Test passed: Linux system information collected correctly.")


# Test unsupported operating system
with patch(
    "event_logs_browser.linux.system_logs.platform.system",
    return_value="Windows"
):

    try:
        get_linux_system_info()

        raise AssertionError(
            "Expected OSError was not raised."
        )

    except OSError as error:
        print("Unsupported OS handled correctly:", error)

print("Test passed: Unsupported operating systems are rejected.")



# Test main Linux collection workflow without journal

with tempfile.TemporaryDirectory() as temp_dir:

    fake_system_info = {
        "operating_system": "Linux",
        "hostname": "test-host",
        "is_root": False
    }

    fake_log_results = {
        "discovered_count": 2,
        "collected_count": 2,
        "failed_count": 0,
        "audit_logs": {
            "status": "available",
            "discovered_count": 1
        },
        "artifacts": [],
        "errors": []
    }

    with patch(
        "event_logs_browser.linux.system_logs.platform.system",
        return_value="Linux"
    ), patch(
        "event_logs_browser.linux.system_logs.get_linux_system_info",
        return_value=fake_system_info
    ), patch(
        "event_logs_browser.linux.system_logs.collect_system_log_files",
        return_value=fake_log_results
    ) as mock_logs, patch(
        "event_logs_browser.linux.system_logs.collect_systemd_journal"
    ) as mock_journal:

        result = collect_linux_system_logs(
            case_directory=temp_dir,
            include_journal=False
        )

        mock_logs.assert_called_once()
        mock_journal.assert_not_called()

    print("Workflow result:", result)

    assert result["collector"] == "DF Analyzer Linux System Logs Collector"
    assert result["system_info"] == fake_system_info
    assert result["systemd_journal"]["status"] == "skipped"
    assert result["audit_logs"]["status"] == "available"
    assert Path(result["host_info_path"]).is_file()
    assert "not running as root" in result["privilege_note"]

print("Test passed: Main Linux workflow works without journal collection.")



# Test main Linux collection workflow with journal enabled

with tempfile.TemporaryDirectory() as temp_dir:

    fake_system_info = {
        "operating_system": "Linux",
        "hostname": "test-host",
        "is_root": True
    }

    fake_log_results = {
        "discovered_count": 2,
        "collected_count": 2,
        "failed_count": 0,
        "audit_logs": {
            "status": "available",
            "discovered_count": 1
        },
        "artifacts": [],
        "errors": []
    }

    fake_journal_results = {
        "status": "success",
        "size_bytes": 1024
    }

    with patch(
        "event_logs_browser.linux.system_logs.platform.system",
        return_value="Linux"
    ), patch(
        "event_logs_browser.linux.system_logs.get_linux_system_info",
        return_value=fake_system_info
    ), patch(
        "event_logs_browser.linux.system_logs.collect_system_log_files",
        return_value=fake_log_results
    ), patch(
        "event_logs_browser.linux.system_logs.collect_systemd_journal",
        return_value=fake_journal_results
    ) as mock_journal:

        result = collect_linux_system_logs(
            case_directory=temp_dir,
            include_journal=True,
            since="2026-12-01 20:20:00",
            until="2026-12-01 20:25:00",
            required_space_bytes=2048
        )

        mock_journal.assert_called_once_with(
            case_directory=temp_dir,
            since="2026-12-01 20:20:00",
            until="2026-12-01 20:25:00",
            required_space_bytes=2048
        )

    print("Journal-enabled workflow:", result)

    assert result["systemd_journal"]["status"] == "success"
    assert result["privilege_note"] == (
        "Collector is running with root privileges."
    )

print("Test passed: Main Linux workflow works with journal collection.")


# Test custom audit log path from auditd.conf

with tempfile.TemporaryDirectory() as temp_dir:
    temp = Path(temp_dir)

    custom_audit_directory = temp / "custom_audit"
    custom_audit_directory.mkdir()

    # Create custom audit log and rotated files
    (custom_audit_directory / "security.log").write_text(
        "Custom audit log",
        encoding="utf-8"
    )

    (custom_audit_directory / "security.log.1").write_text(
        "Rotated custom audit log",
        encoding="utf-8"
    )

    (custom_audit_directory / "security.log.2").write_text(
        "Older rotated audit log",
        encoding="utf-8"
    )

    # Create auditd configuration
    audit_config = temp / "auditd.conf"
    audit_config.write_text(
        f"log_file = {custom_audit_directory}/security.log\n",
        encoding="utf-8"
    )

    discovered_audit_logs = discover_audit_log_files(
        audit_config_path=str(audit_config),
        default_audit_directory=str(temp / "default_audit")
    )

    discovered_names = {
        file.name for file in discovered_audit_logs
    }

    expected_names = {
        "security.log",
        "security.log.1",
        "security.log.2"
    }

    print("Custom audit logs:", sorted(discovered_names))

    assert discovered_names == expected_names

    print(
        "Test passed: Custom audit log path and rotated files "
        "were discovered correctly."
    )
    
    
    # Test missing audit log directory

with tempfile.TemporaryDirectory() as temp_dir:
    temp = Path(temp_dir)

    missing_audit_directory = temp / "missing_audit"
    missing_config = temp / "missing_auditd.conf"

    discovered_logs = discover_audit_log_files(
        audit_config_path=str(missing_config),
        default_audit_directory=str(missing_audit_directory)
    )

    assert discovered_logs == []

    print(
        "Test passed: Missing audit log directory "
        "is handled correctly."
    )

def test_invalid_required_space_values():
    invalid_values = [-1, "1024", True, 1.5]

    for value in invalid_values:
        try:
            collect_systemd_journal(
                case_directory="test_output",
                required_space_bytes=value
            )
            raise AssertionError(
                f"Expected ValueError for value: {value}"
            )
        except ValueError as error:
            assert str(error) == (
                "required_space_bytes must be a non-negative integer."
            )

    print("Test passed: Invalid required space values are rejected.")


test_invalid_required_space_values()