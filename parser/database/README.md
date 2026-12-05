
# Database Schema

## Overview

This directory contains the SQLite database schema for the Digital Forensics Investigation & Analyzer project.

The database uses a centralized Artifact table linked to Evidence Files. Specialized tables store additional information for different forensic artifact types.

## Database Tables

The database consists of ten tables:

1. **Case** – Stores investigation case information.
2. **Evidence_File** – Stores evidence file metadata, SHA256 hashes, and integrity status.
3. **Artifact** – Stores normalized forensic artifacts, timestamps, and raw records.
4. **Process** – Stores process-related forensic records.
5. **Network_Connection** – Stores network connection records.
6. **File_Event** – Stores file-related events.
7. **System_Event** – Stores operating system events.
8. **Browser_History** – Stores browser history and download records.
9. **Collector_Metadata** – Stores collector and host metadata.
10. **Persistence_Artifact** – Stores persistence mechanisms such as registry entries and startup items.

## Relationships

- Evidence_File references Case.
- Artifact references Evidence_File.
- Process references Artifact.
- Network_Connection references Artifact.
- File_Event references Artifact.
- System_Event references Artifact.
- Browser_History references Artifact.
- Collector_Metadata references Artifact.
- Persistence_Artifact references Artifact.

Each specialized artifact table uses artifactID as its primary key and references the central Artifact table.

## Memory Acquisition

Memory acquisition metadata is currently stored in the central Artifact table.

The artifact type is `memory_acquisition`, and its detailed parsed information is preserved in the `raw_record` field.

The original memory dump SHA256 provided in the metadata is preserved as part of the raw record. The metadata JSON file has its own independently calculated SHA256 hash.

## Timestamp Handling

- Timestamps are stored as TEXT using ISO 8601 date-time formats.
- The `original_timestamp` field preserves the original timestamp.
- The `original_timezone` field stores the original timezone when available.
- The `timestamp_utc` field stores the normalized UTC timestamp.

## Evidence Integrity

- Evidence files are registered in the Evidence_File table.
- SHA256 hashes are calculated for imported evidence files.
- The `integrity_status` field records the hash calculation or verification status.
- A calculated hash does not independently prove the authenticity of evidence acquisition.

## Foreign Key Enforcement

Foreign key enforcement should be enabled when opening a SQLite connection:

```sql
PRAGMA foreign_keys = ON;
```

## Schema File

`schema.sql` contains the SQL statements required to create the database tables, primary keys, and foreign key relationships.

## Notes

This schema is designed to support forensic artifact parsing, evidence traceability, data normalization, and unified timeline generation.
