# Role 3 – Functional Validation Report

## 1. Test Environment

- Operating System: Windows 11
- Python Version: 3.14
- psutil Version: 7.2.2
- Repository Branch: feature/volatile-memory
- Validation Date: 2026-12-05

## 2. Syntax Validation

Command:

```bash
py -m compileall -q ./volatile_memory
```

Result: Passed.

Exit code: 0. All five Python source files compiled without syntax errors.

## 3. Process Collector Validation

Command:

```bash
py -m volatile_memory.processes
```

Results:

- Processes collected: 290
- Recorded process count: 290
- Actual process records: 290
- Process tree roots: 17
- Process tree nodes: 290
- Unique PIDs: 290
- Duplicate PIDs: 0

Result: Passed.

The recorded process count matched the actual number of process records. Every collected process appeared exactly once in the process tree.

## 4. Network Collector Validation

Command:

```bash
py -m volatile_memory.network
```

Latest validation results:

- Network connections collected: 181
- TCP connections: 136
- UDP connections: 45
- Network interfaces: 5
- Actual TCP LISTEN entries: 44
- Reported listening entries: 44
- Incorrect listening flags: 0
- Skipped connection records: 0

Result: Passed.

The reported listening count matched the actual TCP connections with LISTEN status in the latest validation. All 44 listening flags were correct, with zero incorrect flags.

No malformed or inaccessible connection records were skipped during the latest execution.

These results represent a point-in-time snapshot and may vary between executions.

## 5. Persistence Collector Validation

Command:

```bash
py -m volatile_memory.persistence
```

Results:

- Registry records: 31
- Startup-folder items: 3
- Collection errors: 0

Registry distribution:

- HKCU Run, 64-bit: 12 records
- HKCU Run, 32-bit: 12 records
- HKLM Run, 64-bit: 2 records
- HKLM RunOnce, 64-bit: 5 records

Startup classifications:

- Metadata files: 2
- Shortcuts or links: 1

Result: Passed.

The two HKCU Run views contained the same 12 name/value entries. These are 24 collected records, not 24 distinct startup values.

## 6. Memory Evidence Verification

The shared repository's memory verification module was tested using the existing memory image in the standalone project. The large evidence file was not copied into the shared repository.

Results:

- Evidence file: memdump.mem
- File size: 9,633,267,712 bytes
- SHA-256:

```text
390182a6d2e308df435f84905a4732bcdbd0ef1d31ed9e1fffe805757a6571d6
```

- Operating System: Windows 11
- Acquisition tool: Exterro FTK Imager
- Acquisition tool version: Unavailable (`null`); not verified against the original acquisition record.
- Acquisition timestamp: Unavailable (`null`)
- Previous verification timestamp: 2026-12-05T00:04:06.508216+00:00

Result: Passed.

The SHA-256 hash matched the previously verified standalone evidence copy.

The FTK Imager version is unavailable (`null`) in the metadata and has not been confirmed against the original acquisition record.

The verification timestamp refers to the previous verification run. The memory file was not re-hashed after the metadata code correction.

## 7. Git Evidence Protection

The following protections were checked:

- Generated files under `output/` are ignored.
- Physical memory images under `evidence/memory/` are ignored.
- Existing generated output files were removed from Git tracking using `git rm --cached`.
- Local output files were preserved.
- The memory dump was not copied into or committed to the shared repository.

The following files were confirmed to match the intended ignore rules:

- `output/processes.json`
- `output/network.json`
- `output/persistence.json`
- `output/memory_acquisition.json`
- `evidence/memory/memdump.mem`

## 8. Overall Result

All four Role 3 modules were executed successfully in the shared repository and their outputs passed the functional checks described above.

The Python syntax check also passed.

These results represent a point-in-time test on the validation machine. Process and network results may vary between executions.

This report documents functional validation; it does not claim exhaustive forensic validation, acquisition authenticity, or complete coverage of all possible persistence mechanisms.
