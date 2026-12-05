# Safe YARA rule documentation
Version 1.0 | Role 6 | Defensive digital forensics

All public rules include severity, confidence, description and version metadata. Matches are investigative indicators, not proof of malware. The private DLL_Header helper does not produce an alert.

| Rule | Required evidence | Limitations / possible false positives |
|---|---|---|
| Persistence_RunKey_Script | Run key, interpreter, AppData or TEMP | Legitimate startup scripts; strings may be unrelated in a large artifact. RunOnce substring may also match. |
| Persistence_Startup_Script | Startup folder, interpreter, AppData or TEMP | Legitimate login scripts; does not prove a file was executed. |
| DLL_Process_Manipulation_Indicators | PE signature and DLL flag; three process API names | Debuggers, security tools; names need not be imports. |
| DLL_Dynamic_Resolution_Indicators | DLL header and three API strings | Legitimate instrumentation and loaders. Low confidence. |
| Webshell_PHP_Request_Execution | PHP marker, request input, execution function | Legitimate admin tools and source comments; no data-flow verification. |
| Webshell_ASPX_Process_Indicators | ASPX marker, request, process APIs, output redirection | Legitimate administration pages; alternate syntax can be missed. |

## Safe operation
- Scan authorized evidence copies read-only; never execute, load, delete or quarantine matched files automatically.
- Hash evidence with SHA-256 before analysis; preserve source path, case ID, acquisition metadata and timestamps. Record scan errors and timeouts rather than marking them clean.
- Use rule metadata for severity/confidence; analyst validates matches using provenance, context and corroborating evidence.
- Size limits: persistence 20 MiB, DLL 50 MiB, webshell 2 MiB (exclusive). Larger files are outside these rules' coverage. Memory dumps, compressed artifacts, JSON-escaped paths, obfuscation and alternate encodings can be missed. Decode or normalize only derived copies with provenance; do not modify originals.
- DLL_Header is a minimal bounded signature check, not full PE validation. Validate real binaries with a trusted PE parser as a separate step.
- No external uploads, active payloads, exploit execution, or destructive actions are required. Synthetic fixture strings are inert and intentionally may match comments.
- Validate on authorized benign and labeled malicious datasets before production use; version-control changes and rerun tests.

## Integration contract
Compile the three .yar files together (or individually; DLL helper resides in its own file). Each public match exposes rule name, tags, and metadata. Suggested alert fields: case_id, rule_name, severity, confidence, source_evidence, sha256, scanned_at_utc, rule_version. Severity is triage priority, not a verdict. Keep original evidence unchanged. The existing scanner/dashboard are not included.

## Extended regression evaluation
180 deterministic synthetic cases include the original 16, repeated pattern variants, mixed-rule matches and boundary inputs. They are not independent malware samples. No rules were changed from the measured baseline.
