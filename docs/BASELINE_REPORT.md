# Precision Test Report — Role 6

**Project:** Digital Forensics Investigation & Analyzer  
**Component:** YARA Detection & Anomaly Analysis  
**Status:** Executed — PASS (16/16 exact rule-set matches)  
**Report version:** 1.1

## 1. Objective and test environment
Validate the six public YARA rules for persistence, suspicious DLLs and webshell indicators against controlled positive and negative fixtures.

| Parameter | Recorded value |
|---|---|
| Execution timestamp (UTC) | 2026-11-28 23:42:02.465996 |
| Execution timestamp (Egypt local time, UTC+2) | 2026-11-29 01:42:02.465996 |
| Operating system | Windows (observed in execution screenshots) |
| Python | 3.12.6 (observed in setup screenshots) |
| YARA | 4.5.4 |
| Dataset | 16 synthetic, inert in-memory fixtures |
| Evidence | `precision_results.json` |

## 2. Methodology
The test suite compiles the rules and compares the actual set of public rule matches against the expected set for every fixture. Six fixtures contain intended suspicious indicators (one per public rule); ten negative fixtures represent benign-like content, incomplete indicators, executable flags, plain text and empty/truncated inputs. DLL fixtures contain minimal synthetic headers, not executable PE files; web fixtures contain inert marker strings, not functioning webshells. Binary classification is evaluated per fixture, and exact rule-set agreement is evaluated separately to detect unintended cross-rule matches.

## 3. Measured results

| Metric | Actual result |
|---|---:|
| True positives (TP) | 6 |
| True negatives (TN) | 10 |
| False positives (FP) | 0 |
| False negatives (FN) | 0 |
| Precision | 100% |
| Recall (sensitivity) | 100% |
| Accuracy | 100% |
| Specificity | 100% |
| F1 score | 100% |
| False positive rate | 0% |
| Exact rule-set agreement | 16/16 (100%) |

Precision = TP/(TP+FP); recall = TP/(TP+FN); accuracy = (TP+TN)/N; specificity = TN/(TN+FP); F1 = 2 × precision × recall/(precision+recall); FPR = FP/(FP+TN). Accuracy, specificity and F1 are derived from the recorded counts. Undefined ratios should be reported as null.

### Confusion matrix

| Actual class | Predicted suspicious | Predicted benign |
|---|---:|---:|
| Suspicious | 6 (TP) | 0 (FN) |
| Benign | 0 (FP) | 10 (TN) |

## 4. Individual rule verification

| Public rule | Positive fixture | Result |
|---|---|---|
| `Persistence_RunKey_Script` | `run_positive` | PASS — exact match |
| `Persistence_Startup_Script` | `startup_positive` | PASS — exact match |
| `DLL_Process_Manipulation_Indicators` | `dll_positive` | PASS — exact match |
| `DLL_Dynamic_Resolution_Indicators` | `dll_dynamic_positive` | PASS — exact match |
| `Webshell_PHP_Request_Execution` | `php_positive` | PASS — exact match |
| `Webshell_ASPX_Process_Indicators` | `aspx_positive` | PASS — exact match |

## 5. Complete test case results

| Fixture | Expected rule set | Actual rule set | Result |
|---|---|---|---|
| `run_positive` | `Persistence_RunKey_Script` | `Persistence_RunKey_Script` | PASS |
| `startup_positive` | `Persistence_Startup_Script` | `Persistence_Startup_Script` | PASS |
| `dll_positive` | `DLL_Process_Manipulation_Indicators` | `DLL_Process_Manipulation_Indicators` | PASS |
| `dll_dynamic_positive` | `DLL_Dynamic_Resolution_Indicators` | `DLL_Dynamic_Resolution_Indicators` | PASS |
| `php_positive` | `Webshell_PHP_Request_Execution` | `Webshell_PHP_Request_Execution` | PASS |
| `aspx_positive` | `Webshell_ASPX_Process_Indicators` | `Webshell_ASPX_Process_Indicators` | PASS |
| `run_negative` | None | None | PASS |
| `startup_negative` | None | None | PASS |
| `dll_negative` | None | None | PASS |
| `exe_negative` | None | None | PASS |
| `text_negative` | None | None | PASS |
| `php_negative` | None | None | PASS |
| `aspx_negative` | None | None | PASS |
| `empty_negative` | None | None | PASS |
| `truncated_negative` | None | None | PASS |
| `php_multi_negative` | None | None | PASS |

## 6. Reproduction
From the package root, with the appropriate Python environment active:

```powershell
python -m pip install -r requirements.txt
python yara_engine/tests/test_precision.py
```

The script writes `yara_engine/docs/precision_results.json` and is designed to exit nonzero on a mismatch. Retain the original JSON with this report. The results in this report were verified against the supplied JSON; the test was executed on the contributor's device, not rerun by the report editor.

## 7. Limitations and safe interpretation
These hand-designed fixtures verify the intended logic only. They are not independent real-world malware samples, and the small dataset does not establish production detection accuracy. Legitimate software may match suspicious indicators, and obfuscated, compressed, oversized or differently encoded artifacts may be missed. A YARA match is an investigative indicator, not proof of maliciousness. Follow `SAFE_RULE_DOCUMENTATION.md`, preserve evidence integrity, and use authorized read-only evidence copies. Before production use, expand testing with independent labeled datasets and report per-rule performance, provenance and false positives.

## 8. Conclusion
All 16 test fixtures achieved exact expected rule-set agreement using YARA 4.5.4. All six public rules matched their designated positive fixture; none of the ten negative fixtures generated a public match. The rule suite passes the defined synthetic acceptance test and is ready for integration testing with the team's scanning engine. Production validation and end-to-end integration are outside the scope of this report.
