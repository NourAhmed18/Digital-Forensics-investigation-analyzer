import platform
import pytest
import tempfile
from pathlib import Path
from event_logs_browser.linux.system_logs import get_linux_system_info
from unittest.mock import patch
from event_logs_browser.linux.system_logs import collect_linux_system_logs
from event_logs_browser.linux.system_logs import estimate_journal_size
from event_logs_browser.linux.system_logs import (
    discover_system_log_files,
    discover_audit_log_files
)


def test_discover_linux_system_log_files():
    with tempfile.TemporaryDirectory() as temp_dir:
        temp = Path(temp_dir)

        log_directory = temp / "var" / "log"
        audit_directory = log_directory / "audit"

        audit_directory.mkdir(parents=True)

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

        (audit_directory / "audit.log").write_text(
            "Sample audit log",
            encoding="utf-8"
        )

        (audit_directory / "audit.log.1").write_text(
            "Rotated audit log",
            encoding="utf-8"
        )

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

        assert discovered_names == expected_names
        assert "ignore.txt" not in discovered_names


import json

from event_logs_browser.linux.system_logs import (
    collect_system_log_files
)


def test_collect_linux_system_log_files():
    with tempfile.TemporaryDirectory() as temp_dir:
        temp = Path(temp_dir)

        log_directory = temp / "var" / "log"
        audit_directory = log_directory / "audit"
        case_directory = temp / "case_001"

        audit_directory.mkdir(parents=True)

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

        result = collect_system_log_files(
            case_directory=str(case_directory),
            log_directory=str(log_directory),
            audit_config_path=str(temp / "missing_auditd.conf")
        )

        assert result["discovered_count"] == 3
        assert result["collected_count"] == 3
        assert result["failed_count"] == 0

        for artifact in result["artifacts"]:
            collected_file = Path(artifact["collected_path"])

            assert collected_file.is_file()
            assert artifact["integrity_verified"] is True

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


from unittest.mock import patch

from event_logs_browser.linux.system_logs import (
    check_available_disk_space
)


def test_check_available_disk_space():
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

            assert result["enough_space"] is False



def test_estimate_journal_size_success():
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

        assert result["status"] == "success"
        assert result["estimated_size_bytes"] == 100 * 1024 * 1024
        assert result["required_space_bytes"] == int(
            100 * 1024 * 1024 * 1.5
        )



# Test journal size estimation when journalctl fails
def test_estimate_journal_size_command_failure():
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

        assert result["status"] == "failed"
        assert "Permission denied" in result["error"]


# Test journal size estimation with unexpected output
def test_estimate_journal_size_unexpected_output():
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

        assert result["status"] == "failed"


print("Test passed: Journal estimation failure handling works.")





from event_logs_browser.linux.system_logs import (
    collect_systemd_journal
)


def test_collect_systemd_journal_success():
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



def test_collect_systemd_journal_unavailable():
    with tempfile.TemporaryDirectory() as temp_dir:

        with patch(
            "event_logs_browser.linux.system_logs.shutil.which",
            return_value=None
        ):

            result = collect_systemd_journal(
                case_directory=temp_dir
            )

        assert result["status"] == "unavailable"
        assert "journalctl" in result["error"]
        
print("Test passed: Missing journalctl is handled correctly.")



def test_collect_systemd_journal_insufficient_disk_space():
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

        assert result["status"] == "insufficient_disk_space"

        # journalctl must not execute
        mock_run.assert_not_called()
        
print("Test passed: Insufficient disk space is handled correctly.")




def test_collect_systemd_journal_failed_export_cleanup():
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

        assert result["status"] == "failed"

        output_file = (
            Path(temp_dir)
            / "linux_logs"
            / "journal"
            / "systemd-journal.export"
        )

        assert not output_file.exists()
        
print("Test passed: Failed journal exports are cleaned up.")



def test_collect_systemd_journal_existing_evidence_protected():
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
                pass

        assert existing_file.read_bytes() == original_content
print("Test passed: Existing evidence is never overwritten.")


def test_collect_systemd_journal_empty_export():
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
def test_filtered_journal_requires_explicit_disk_space():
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

        assert result["status"] == "required_space_not_specified"
        assert "required_space_bytes" in result["error"]

        mock_estimate.assert_not_called()
        mock_disk_check.assert_not_called()
        mock_run.assert_not_called()
        
print(
    "Test passed: Filtered journal export requires "
    "an explicit disk-space value."
)


def test_collect_systemd_journal_time_filters():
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

        assert "--since" in command
        assert "2026-12-01 20:20:00" in command

        assert "--until" in command
        assert "2026-12-01 20:25:00" in command
        
print("Test passed: Journal time filters are applied correctly.")



# Test Linux system information

@pytest.mark.skipif(
    platform.system() != "Linux",
    reason="Linux-specific test"
)

def test_get_linux_system_info():
    system_info = get_linux_system_info()

    assert system_info["operating_system"] == "Linux"
    assert system_info["hostname"]
    assert system_info["kernel_release"]
    assert system_info["architecture"]
    assert system_info["python_version"]
    assert system_info["detection_timestamp_utc"]

print("Test passed: Linux system information collected correctly.")


# Test unsupported operating system
def test_unsupported_operating_system():
    with patch(
        "event_logs_browser.linux.system_logs.platform.system",
        return_value="Windows"
    ):

        try:
            get_linux_system_info()

            raise AssertionError(
                "Expected OSError was not raised."
            )

        except OSError:
            pass
        
print("Test passed: Unsupported operating systems are rejected.")



# Test main Linux collection workflow without journal

def test_collect_linux_system_logs_without_journal():
    fake_system_info = {
        "operating_system": "Linux",
        "hostname": "test-host",
        "kernel_release": "test-kernel",
        "architecture": "x86_64",
        "python_version": "3.14.7",
        "detection_timestamp_utc": "2026-12-05T00:00:00Z",
        "is_root": False
    }

    fake_log_results = {
        "status": "success",
        "collected_files": [],
        "audit_logs": {
            "status": "available"
        }
    }

    with tempfile.TemporaryDirectory() as temp_dir:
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

            assert result["collector"] == "DF Analyzer Linux System Logs Collector"
            assert result["system_info"] == fake_system_info
            assert result["systemd_journal"]["status"] == "skipped"
            assert result["audit_logs"]["status"] == "available"
            assert Path(result["host_info_path"]).is_file()
            assert "not running as root" in result["privilege_note"]            

print("Test passed: Main Linux workflow works without journal collection.")



# Test main Linux collection workflow with journal enabled

def test_collect_linux_system_logs_with_journal():
    fake_system_info = {
        "operating_system": "Linux",
        "hostname": "test-host",
        "kernel_release": "test-kernel",
        "architecture": "x86_64",
        "python_version": "3.14.7",
        "detection_timestamp_utc": "2026-12-05T00:00:00Z",
        "is_root": True
    }

    fake_log_results = {
        "status": "success",
        "collected_files": [],
        "audit_logs": {
            "status": "available"
        }
    }

    with tempfile.TemporaryDirectory() as temp_dir:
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
            return_value={"status": "success"}
        ) as mock_journal:

            result = collect_linux_system_logs(
                case_directory=temp_dir,
                include_journal=True,
                since="2026-12-01",
                until="2026-12-05",
                required_space_bytes=2048
            )

            mock_journal.assert_called_once_with(
                case_directory=temp_dir,
                since="2026-12-01",
                until="2026-12-05",
                required_space_bytes=2048
            )

            assert result["systemd_journal"]["status"] == "success"
            assert "root privileges" in result["privilege_note"]
            
print("Test passed: Main Linux workflow works with journal collection.")


# Test custom audit log path from auditd.conf

def test_discover_custom_audit_log_path_and_rotated_files():
    with tempfile.TemporaryDirectory() as temp_dir:
        temp_path = Path(temp_dir)

        audit_dir = temp_path / "custom_audit"
        audit_dir.mkdir()

        (audit_dir / "security.log").write_text("audit log")
        (audit_dir / "security.log.1").write_text("rotated log 1")
        (audit_dir / "security.log.2").write_text("rotated log 2")

        config_file = temp_path / "auditd.conf"
        config_file.write_text(
            f"log_file = {audit_dir}/security.log\n"
        )

        discovered_files = discover_audit_log_files(
            audit_config_path=str(config_file)
        )

        discovered_names = {
            Path(file_path).name for file_path in discovered_files
        }

        assert discovered_names == {
            "security.log",
            "security.log.1",
            "security.log.2"
        }
        
    print(
        "Test passed: Custom audit log path and rotated files "
        "were discovered correctly."
    )
    
    
    # Test missing audit log directory

def test_discover_missing_audit_log_directory():
    with tempfile.TemporaryDirectory() as temp_dir:
        config_file = Path(temp_dir) / "auditd.conf"

        config_file.write_text(
            "log_file = /nonexistent/path/security.log\n"
        )

        discovered_files = discover_audit_log_files(
            audit_config_path=str(config_file)
        )

        assert discovered_files == []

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


