# Digital Forensics Investigation & Analyzer
## Role 3: Volatile Artifacts & Memory Acquisition

### 1. Project Overview

Role 3 collects and documents volatile system information and selected persistence artifacts from a Windows system.

The module provides four main functions:

- Process collection and process-tree construction.
- Network connections and interface collection.
- Windows Registry and Startup-folder persistence collection.
- Verification and documentation of an existing physical memory image.

### 2. Technologies Used

- Python 3.14
- psutil 7.2.2
- Windows Registry (`winreg`)
- SHA-256 hashing
- Exterro FTK Imager (version unavailable; requires confirmation against the original acquisition record)

### 3. Project Structure

```text
Digital-Forensics-Shared/
├── evidence/
│   └── memory/
│       └── memdump.mem
├── output/
│   └── (generated JSON files)
├── docs/
│   └── VALIDATION_REPORT.md
├── volatile_memory/
│   ├── __init__.py
│   ├── processes.py
│   ├── network.py
│   ├── persistence.py
│   └── memory.py
├── requirements.txt
├── .gitignore
└── ROLE3_README.md
```

Generated outputs and physical memory images are local evidence files and must not be committed to the repository.

### 4. Installation

Install the required dependency:

```bash
py -m pip install -r requirements.txt
```

The project requires:

```text
psutil==7.2.2
```

### 5. Running the Collectors

Run commands from the repository root directory.

**Process Collection**

```bash
py -m volatile_memory.processes
```

Collects process information, including PID, parent PID, executable details, username, status, creation time, accessible executable hashes, and a process tree.

**Network Collection**

```bash
py -m volatile_memory.network
```

Collects TCP/UDP connections, listening TCP connections, process associations where accessible, and network interface information.

**Persistence Collection**

```bash
py -m volatile_memory.persistence
```

Collects selected Windows Registry Run/RunOnce entries from supported registry views and items from the current-user and all-users Startup folders.

**Memory Evidence Verification**

```bash
py -m volatile_memory.memory
```

Verifies an existing memory image by calculating its SHA-256 hash and recording its metadata. This module does not acquire physical memory.

### 6. Memory Acquisition

Physical memory acquisition is performed separately using FTK Imager.

The expected evidence location is:

```text
evidence/memory/memdump.mem
```

The Python memory module verifies the existing image and records:

- File name and size.
- SHA-256 hash.
- Operating system information.
- Acquisition-tool metadata.
- Verification timestamp.
- Known limitations.

The acquisition timestamp is currently unavailable and is recorded as `null`. The FTK Imager version must also be confirmed against the original acquisition record.

### 7. Functional Validation Results

The updated modules were executed and tested in the shared repository.

**Process Collector**

- 290 processes collected.
- 290 process records written.
- 17 process-tree roots.
- 290 tree nodes.
- 290 unique PIDs.
- Zero duplicate PIDs.

**Network Collector**

- 181 connections collected.
- 136 TCP connections.
- 45 UDP connections.
- 5 network interfaces.
- 44 actual TCP LISTEN entries.
- 44 connections correctly marked as listening.
- Zero incorrect listening flags.
- Zero skipped connection records.

**Persistence Collector**

- 31 Registry records.
- 3 Startup-folder items.
- Zero reported collection errors.

Registry distribution:

- HKCU Run, 64-bit: 12 records.
- HKCU Run, 32-bit: 12 records.
- HKLM Run, 64-bit: 2 records.
- HKLM RunOnce, 64-bit: 5 records.

The two HKCU Run views contain the same 12 name/value entries, so these are collected records rather than 24 distinct startup values.

**Memory Evidence Verification**

- File size: 9,633,267,712 bytes.
- SHA-256:

```text
390182a6d2e308df435f84905a4732bcdbd0ef1d31ed9e1fffe805757a6571d6
```

- The hash matches the previously verified standalone evidence copy.
- Acquisition timestamp remains unavailable.
- Acquisition tool version remains unverified.

These results are point-in-time validation results from the tested Windows system. Process and network counts may differ on other executions or machines.

### 8. Evidence Integrity and Security

- SHA-256 hashing is used to verify memory evidence and accessible process executables.
- Collection timestamps and relevant metadata are recorded in JSON outputs.
- Generated forensic outputs may contain sensitive host information.
- Physical memory images may contain confidential data and must not be committed to GitHub.
- The repository `.gitignore` excludes generated output files and memory images.

### 9. Limitations

- Some process and network details may be inaccessible without sufficient privileges.
- Process and network information can change during collection.
- Persistence collection covers selected Registry locations and Startup folders, not every possible persistence mechanism.
- Registry entries found in multiple views may represent duplicate name/value records.
- Memory acquisition is performed separately using FTK Imager.
- The acquisition timestamp and FTK Imager version require confirmation from the original acquisition record.
- A matching SHA-256 hash verifies file consistency but does not independently establish acquisition authenticity or completeness.

### 10. Role 3 Deliverables

- Process collector and process tree.
- Network connections and interfaces collector.
- Persistence artifacts collector.
- Memory evidence metadata and verification module.
- Memory acquisition documentation and verification wrapper.
- JSON evidence outputs generated locally.- Memory evidence metadata and verification module.
- Memory acquisition documentation and verification wrapper.
- JSON evidence outputs generated locally
