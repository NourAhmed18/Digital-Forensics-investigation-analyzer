
import json
import os
import platform
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
import shlex

from ..common.evidence_copy import copy_evidence
from ..common.hashing import calculate_sha256
from ..common.metadata import create_artifact_metadata, save_metadata_json


def get_linux_system_info() -> dict:
    """
    Detect Linux distribution and basic host information.
    """

    if platform.system() != "Linux":
        raise OSError("This collector can only run on Linux systems.")

    return {
        "operating_system": platform.system(),
        "hostname": platform.node(),
        "kernel_release": platform.release(),
        "architecture": platform.machine(),
        "python_version": platform.python_version(),
        "username": os.getenv("USER") or os.getenv("LOGNAME"),
        "is_root": hasattr(os, "geteuid") and os.geteuid() == 0,
        "distribution": (
            platform.freedesktop_os_release()
            if hasattr(platform, "freedesktop_os_release")
            else {}
        ),
        "timezone": datetime.now().astimezone().tzname(),
        "detection_timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    


def discover_system_log_files(
    log_directory: str = "/var/log",
    audit_config_path: str = "/etc/audit/auditd.conf"
) -> list:
    log_root = Path(log_directory)

    if not log_root.is_dir():
        return []

    log_patterns = [
        "auth.log*",
        "syslog*",
        "kern.log*",
        "boot.log*",
        "cron.log*",
        "messages*",
        "secure*",
    ]

    discovered_files = set()

    # Discover standard Linux system logs.
    for pattern in log_patterns:
        for file_path in log_root.glob(pattern):
            if file_path.is_file():
                discovered_files.add(file_path)

    # Discover audit logs using auditd configuration.
    audit_files = discover_audit_log_files(
        audit_config_path=audit_config_path,
        default_audit_directory=str(log_root / "audit")
    )

    discovered_files.update(audit_files)

    return sorted(discovered_files)


def discover_audit_log_files(
    audit_config_path: str = "/etc/audit/auditd.conf",
    default_audit_directory: str = "/var/log/audit"
) -> list:
    """
    Discover Linux audit logs using the auditd configuration.
    Falls back to the default audit log directory if no custom
    log_file path is configured.
    """

    audit_log_path = None
    config_file = Path(audit_config_path)

    if config_file.is_file():
        try:
            with config_file.open("r", encoding="utf-8", errors="replace") as file:
                for line in file:
                    line = line.strip()

                    if not line or line.startswith("#"):
                        continue

                    key, separator, value = line.partition("=")

                    if separator and key.strip() == "log_file":
                        try:
                            parsed_value = shlex.split(value, comments=True)

                            if not parsed_value:
                                continue

                            configured_path = parsed_value[0]

                            if configured_path:
                                audit_log_path = Path(configured_path)
                                break

                        except ValueError:
                            continue

        except OSError:
            pass

    if audit_log_path is not None:
        audit_directory = audit_log_path.parent
        audit_pattern = f"{audit_log_path.name}*"
    else:
        audit_directory = Path(default_audit_directory)
        audit_pattern = "audit.log*"

    if not audit_directory.is_dir():
        return []

    return sorted(
        file_path
        for file_path in audit_directory.glob(audit_pattern)
        if file_path.is_file()
    )



def collect_system_log_files(
    case_directory: str,
    log_directory: str = "/var/log",
    audit_config_path: str = "/etc/audit/auditd.conf"
) -> dict:
    """
    Collect Linux system log files and preserve their original format.
    Each copied file is verified using SHA-256.
    """

    discovered_files = discover_system_log_files(
        log_directory=log_directory,
        audit_config_path=audit_config_path
    )
    audit_files = discover_audit_log_files(
        audit_config_path=audit_config_path,
        default_audit_directory=str(Path(log_directory) / "audit")
    )

    case_root = Path(case_directory)
    evidence_directory = case_root / "linux_logs" / "files"
    metadata_directory = case_root / "linux_logs" / "metadata"

    evidence_directory.mkdir(parents=True, exist_ok=True)
    metadata_directory.mkdir(parents=True, exist_ok=True)

    collected_artifacts = []
    errors = []

    for source_file in discovered_files:
        try:
            try:
                relative_path = source_file.resolve().relative_to(
                    Path(log_directory).resolve()
                )
            except ValueError:
                relative_path = Path("audit") / source_file.name

            destination_file = evidence_directory / relative_path

            copy_result = copy_evidence(
                str(source_file),
                str(destination_file)
            )

            artifact_metadata = create_artifact_metadata(
                source_path=str(source_file),
                collected_path=str(destination_file),
                artifact_type="linux_system_log",
                collection_tool="DF Analyzer Linux System Logs Collector"
            )

            artifact_metadata["source_sha256"] = copy_result["source_sha256"]
            artifact_metadata["integrity_verified"] = copy_result["integrity_verified"]

            metadata_file = metadata_directory / relative_path.parent / f"{source_file.name}.json"

            save_metadata_json(
                artifact_metadata,
                str(metadata_file)
            )

            collected_artifacts.append({
                "name": source_file.name,
                "source_path": str(source_file),
                "collected_path": str(destination_file),
                "size_bytes": destination_file.stat().st_size,
                "sha256": copy_result["copied_sha256"],
                "integrity_verified": copy_result["integrity_verified"]
            })

        except Exception as error:
            errors.append({
                "source_path": str(source_file),
                "error": str(error)
            })

    return {
        "discovered_count": len(discovered_files),
        "collected_count": len(collected_artifacts),
        "failed_count": len(errors),
        "audit_logs": {
            "status": "available" if audit_files else "not_found",
            "discovered_count": len(audit_files)
        },
        "artifacts": collected_artifacts,
        "errors": errors
    }


def check_available_disk_space(
    output_directory: str,
    required_space_bytes: int
) -> dict:
    """
    Check whether enough disk space is available
    before collecting systemd journal records.
    """

    output_path = Path(output_directory)
    output_path.mkdir(parents=True, exist_ok=True)

    disk_usage = shutil.disk_usage(output_path)

    available_bytes = disk_usage.free
    enough_space = available_bytes >= required_space_bytes

    return {
        "output_directory": str(output_path.resolve()),
        "available_space_bytes": available_bytes,
        "required_space_bytes": required_space_bytes,
        "enough_space": enough_space
    }

def estimate_journal_size() -> dict:
    """
    Estimate the size of systemd journal data
    using journalctl disk usage information.
    """

    try:
        result = subprocess.run(
            ["journalctl", "--disk-usage"],
            capture_output=True,
            text=True,
            check=False,
            env={**os.environ, "LC_ALL": "C"}
        )

        if result.returncode != 0:
            return {
                "status": "failed",
                "error": result.stderr.strip()
            }

        output = result.stdout.strip()
        import re

        match = re.search(
            r"take up ([\d.]+)([KMGTP]) in the file system",
            output
        )

        if not match:
            return {
                "status": "failed",
                "error": "Could not parse journal disk usage."
            }

        size_value = float(match.group(1))
        unit = match.group(2)

        unit_multipliers = {
            "K": 1024,
            "M": 1024 ** 2,
            "G": 1024 ** 3,
            "T": 1024 ** 4,
            "P": 1024 ** 5
        }

        estimated_size_bytes = int(
            size_value * unit_multipliers[unit]
        )
        
        safety_margin = 1.5

        required_space_bytes = int(
            estimated_size_bytes * safety_margin
        )

        return {
            "status": "success",
            "journal_disk_usage": output,
            "estimated_size_bytes": estimated_size_bytes,
            "required_space_bytes": required_space_bytes
        }

    except OSError as error:
        return {
            "status": "failed",
            "error": str(error)
        }

def collect_systemd_journal(
    case_directory: str,
    since: str | None = None,
    until: str | None = None,
    required_space_bytes: int | None = None
) -> dict:
    """
    Export systemd journal records in their native export format.
    The original journal files are never modified.
    """

    if required_space_bytes is not None:
        if (
            not isinstance(required_space_bytes, int)
            or isinstance(required_space_bytes, bool)
            or required_space_bytes < 0
        ):
            raise ValueError(
                "required_space_bytes must be a non-negative integer."
            )

    if shutil.which("journalctl") is None:
        return {
            "status": "unavailable",
            "error": "journalctl command was not found."
        }

    journal_directory = (
        Path(case_directory) / "linux_logs" / "journal"
    )
    journal_directory.mkdir(parents=True, exist_ok=True)
    
    if required_space_bytes is None:

        if since or until:
            return {
                "status": "required_space_not_specified",
                "error": (
                    "A required_space_bytes value must be provided "
                    "when exporting a time-filtered journal."
                )
            }

        journal_estimate = estimate_journal_size()

        if journal_estimate["status"] != "success":
            return {
                "status": "size_estimation_failed",
                "error": journal_estimate.get(
                    "error",
                    "Could not estimate systemd journal size."
                )
            }

        required_space_bytes = journal_estimate["required_space_bytes"]

    space_check = check_available_disk_space(
        str(journal_directory),
        required_space_bytes
    )

    if not space_check["enough_space"]:
        return {
            "status": "insufficient_disk_space",
            "disk_space": space_check,
            "error": "Not enough disk space to export systemd journal."
        }

    output_file = journal_directory / "systemd-journal.export"

    if output_file.exists():
        raise FileExistsError(
            f"Journal export already exists: {output_file}"
        )

    command = [
        "journalctl",
        "--no-pager",
        "--output=export"
    ]

    if since:
        command.extend(["--since", since])

    if until:
        command.extend(["--until", until])

    collection_start = datetime.now(timezone.utc).isoformat()

    try:
        with output_file.open("xb") as journal_output:
            result = subprocess.run(
                command,
                stdout=journal_output,
                stderr=subprocess.PIPE,
                text=True,
                check=False
            )

        if result.returncode != 0:
            output_file.unlink(missing_ok=True)

            return {
                "status": "failed",
                "return_code": result.returncode,
                "error": result.stderr.strip()
            }

        if not output_file.is_file() or output_file.stat().st_size == 0:
            output_file.unlink(missing_ok=True)

            return {
                "status": "empty",
                "error": "No journal records were exported."
            }

        journal_metadata = {
            "artifact_name": output_file.name,
            "artifact_type": "linux_systemd_journal",
            "source": "systemd-journald",
            "collected_path": str(output_file.resolve()),
            "collection_start_utc": collection_start,
            "collection_end_utc": datetime.now(timezone.utc).isoformat(),
            "export_format": "systemd journal export",
            "command": command,
            "since": since,
            "until": until,
            "size_bytes": output_file.stat().st_size,
            "sha256": calculate_sha256(str(output_file)),
            "integrity_hash_algorithm": "SHA-256",
            "collection_tool": "DF Analyzer Linux System Logs Collector",
            "warning": (
                "The exported records are limited to those accessible "
                "to the account running journalctl."
            ),
            "stderr": result.stderr.strip()
        }

        metadata_file = journal_directory / "journal_metadata.json"

        save_metadata_json(
            journal_metadata,
            str(metadata_file)
        )

        return {
            "status": "success",
            "collected_path": str(output_file.resolve()),
            "size_bytes": journal_metadata["size_bytes"],
            "sha256": journal_metadata["sha256"],
            "metadata_path": str(metadata_file.resolve())
        }

    except Exception:
        output_file.unlink(missing_ok=True)
        raise


def collect_linux_system_logs(
    case_directory: str,
    include_journal: bool = True,
    since: str | None = None,
    until: str | None = None,
    audit_config_path: str = "/etc/audit/auditd.conf",
    required_space_bytes: int | None = None
) -> dict:
    """
    Run the Linux system logs collection workflow.

    Collects host information, traditional system log files,
    and optionally the systemd journal.
    """

    if platform.system() != "Linux":
        raise OSError("This collector can only run on Linux systems.")

    case_root = Path(case_directory)
    linux_directory = case_root / "linux_logs"
    linux_directory.mkdir(parents=True, exist_ok=True)

    collection_start = datetime.now(timezone.utc).isoformat()

    # 1. Collect host information
    system_info = get_linux_system_info()

    host_info_path = linux_directory / "host_info.json"

    save_metadata_json(
        system_info,
        str(host_info_path)
    )

    # 2. Collect traditional log files
    log_results = collect_system_log_files(
        case_directory=str(case_root),
        audit_config_path=audit_config_path
    )

    # 3. Collect systemd journal
    if include_journal:
        journal_results = collect_systemd_journal(
            case_directory=str(case_root),
            since=since,
            until=until,
            required_space_bytes=required_space_bytes
        )
    else:
        journal_results = {
            "status": "skipped",
            "reason": "Journal collection was disabled."
        }

    return {
        "collector": "DF Analyzer Linux System Logs Collector",
        "collection_start_utc": collection_start,
        "collection_end_utc": datetime.now(timezone.utc).isoformat(),
        "system_info": system_info,
        "host_info_path": str(host_info_path.resolve()),
        "log_files": log_results,
        "audit_logs": log_results["audit_logs"],
        "systemd_journal": journal_results,
        "privilege_note": (
            "Collector is running with root privileges."
            if system_info["is_root"]
            else (
                "Collector is not running as root. "
                "Some protected logs or journal records may be inaccessible."
            )
        )
    }

