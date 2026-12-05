# Digital Forensics Investigation & Analyzer

## 1. Project Overview

Digital Forensics Investigation & Analyzer is a system designed to collect, analyze, and visualize digital forensic evidence from endpoints.

The system combines different forensic collection and analysis modules into a unified workflow to help investigators examine system artifacts, detect suspicious activity, and generate forensic reports.

## 2. System Architecture

The system consists of six main components:

- Cross-Platform Collector Agent
- Volatile Artifacts & Memory Acquisition
- Event Logs, Browser & Historical Artifacts
- Parser, SQLite & Timeline Engine
- YARA Detection Engine
- Dashboard & Reporting

Each component is responsible for a specific task and communicates with the system through structured evidence packages and normalized data.

## 3. System Workflow

1. The Collector Agent identifies the target system and creates a case directory.
2. Collection modules gather volatile and historical artifacts.
3. Collected evidence is stored in a structured case package.
4. The Parser Engine processes and normalizes the collected artifacts.
5. Parsed records are stored in the SQLite database.
6. The YARA Detection Engine scans supported evidence and generates alerts.
7. The Dashboard displays evidence, alerts, and the unified timeline.
8. The Reporting Engine generates forensic reports.

## 4. Main Components

### 4.1 Collector Agent

Responsible for identifying the host system, organizing collection operations, and managing the collection process.

### 4.2 Volatile Artifacts & Memory Acquisition

Responsible for collecting running processes, network connections, persistence indicators, and supported memory artifacts.

### 4.3 Historical Artifacts Collection

Responsible for collecting operating-system event logs, browser history, download records, and other supported historical artifacts.

### 4.4 Parser & Timeline Engine

Responsible for parsing collected evidence, normalizing timestamps, storing records in SQLite, and generating a unified timeline.

### 4.5 YARA Detection Engine

Responsible for scanning supported evidence using YARA rules and generating structured detection alerts.

### 4.6 Dashboard & Reporting

Responsible for displaying cases, evidence, alerts, and timeline information, as well as exporting forensic reports.

## 5. Data Flow

The system follows a sequential forensic workflow:

Endpoint → Collector → Evidence Package → Parser Engine → SQLite Database → YARA Detection & Timeline → Dashboard & Reports

## 6. Evidence Integrity

The system aims to preserve evidence integrity throughout the investigation process.

- Preserve original evidence whenever possible.
- Calculate file hashes where applicable.
- Record timestamps and source paths.
- Document collection tools and limitations.
- Maintain traceability between parsed records and original evidence.

## 7. Integration Strategy

All modules will be developed independently using agreed-upon interfaces and a shared evidence-package structure.

The integration branch will be used to combine, test, and review individual components before merging the final working version into the main branch.



# Digital Forensics Investigation & Analyzer
## Proposed Integration Structure

### A. GitHub Repository – Source Code

```text
Digital-Forensics-investigation-analyzer/
│
├── collector/
│   ├── __init__.py
│   ├── core.py
│   ├── cli.py
│   ├── host_info.py
│   ├── collector_config.json
│   └── README.md
│
├── volatile_memory/
│   ├── __init__.py
│   ├── memory.py
│   ├── processes.py
│   ├── network.py
│   ├── persistence.py
│   └── ROLE3_README.md
│
├── event_logs_browser/
│   ├── windows/
│   ├── browsers/
│   ├── common/
│   └── tests/
│
├── parser/
│   ├── process_parser.py
│   ├── network_parser.py
│   ├── persistence_parser.py
│   ├── event_logs_parser.py       # TO BE ADDED
│   ├── timeline_engine.py         # TO BE ADDED
│   ├── run_process_pipeline.py
│   ├── run_network_pipeline.py
│   ├── run_persistence_pipeline.py
│   └── database/
│       ├── db.py
│       ├── schema.sql
│       ├── process_writer.py
│       ├── network_writer.py
│       ├── persistence_writer.py
│       ├── event_logs_writer.py   # TO BE ADDED
│       └── README.md
│
├── yara_engine/
│   ├── __init__.py
│   ├── scanner.py
│   ├── output.py
│   └── rules/
│       ├── persistence.yar
│       ├── suspicious_dll.yar
│       ├── test_rule.yar
│       └── webshell.yar
│
├── dashboard/
│   └── .gitkeep                  # Implementation pending
│
├── tests/
│   ├── test_collector.py
│   ├── test_process_parser.py
│   ├── test_process_writer.py
│   ├── test_network_parser.py
│   ├── test_network_writer.py
│   ├── test_persistence_parser.py
│   ├── test_persistence_writer.py
│   ├── test_scanner.py
│   ├── test_memory_data.py
│   ├── test_volatile_processes.py # TO BE ADDED
│   ├── test_volatile_network.py   # TO BE ADDED
│   └── test_volatile_persistence.py # TO BE ADDED
│
├── sample_data/
│   ├── processes_sample.json
│   ├── network_sample.json
│   ├── persistence_sample.json
│   └── event_logs/
│
├── docs/
│   ├── system_architecture.md
│   ├── module_interfaces.md
│   ├── evidence_package_spec.md
│   ├── collector-agent.md
│   ├── integration_plan.md
│   ├── integration_checklist.md
│   └── case_package_structure.md  # TO BE ADDED
│
├── requirements.txt
├── .gitignore
└── README.md
```

### B. Runtime – Case Package

كل مرة نشغّل فيها التحقيق، الـ Collector ينشئ Case منفصلة:

```text
cases/
└── CASE_001_YYYYMMDD/
    │
    ├── config/
    │   └── collector_config.json
    │
    ├── evidence/
    │   ├── host/
    │   │   └── host_info.json
    │   │
    │   ├── memory/
    │   │   └── memdump.mem
    │   │
    │   └── modules/
    │       ├── volatile_memory/
    │       │   ├── processes.json
    │       │   ├── network.json
    │       │   └── persistence.json
    │       │
    │       └── event_logs_browser/
    │           ├── event_logs/
    │           │   ├── Security.evtx
    │           │   ├── System.evtx
    │           │   └── Application.evtx
    │           │
    │           └── browser/
    │               ├── chrome/
    │               ├── edge/
    │               └── firefox/
    │
    ├── analysis/
    │   ├── parsed/
    │   │   ├── processes.json
    │   │   ├── network.json
    │   │   ├── persistence.json
    │   │   └── event_logs.json
    │   │
    │   ├── database/
    │   │   └── forensics.db
    │   │
    │   ├── memory/
    │   │   └── volatility_results/
    │   │
    │   └── timeline/
    │       └── timeline.json
    │
    ├── alerts/
    │   └── yara/
    │       └── detections.json
    │
    ├── reports/
    │
    ├── metadata/
    │   ├── manifest.json
    │   ├── collection_summary.json
    │   └── chain_of_custody.json
    │
    └── logs/
        ├── collector.log
        └── analysis.log
```

### C. Responsibilities and Output Paths

| Module | Reads / Receives | Output |
|---|---|---|
| Collector | Case configuration | Case folder, host info, manifest |
| Volatile Memory | Live system / acquired memory file | evidence/modules/volatile_memory/ |
| Event Logs & Browser | Windows logs and browser sources | evidence/modules/event_logs_browser/ |
| Parser | Raw evidence and structured JSON | analysis/parsed/ |
| Database | Parsed and normalized records | analysis/database/forensics.db |
| Timeline | Normalized database records | analysis/timeline/ |
| YARA | Original evidence files and YARA rules | alerts/yara/ |
| Dashboard | Database, timeline, alerts, metadata | Displays investigation results |
| Reporting | Case data and analysis results | reports/ |

### D. Important Rules

1. Original evidence must never be modified.
2. Analysis outputs must be kept separate from original evidence.
3. All modules must use the same case ID.
4. Every evidence file must be traceable through its path and SHA-256.
5. Every module must document its inputs, outputs, dependencies, and errors.
6. Tests and sample data remain in the repository; real investigation evidence stays outside GitHub.
7. The Dashboard is implemented after the data interfaces are agreed upon and tested.

**Status:** Proposed integration structure. It requires team approval and implementation; it is not a statement that all listed files and folders already exist.
