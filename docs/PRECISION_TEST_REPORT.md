# Extended precision test report

Executed: 2026-11-29T00:19:56.306356+00:00 | YARA 4.5.4 | Python 3.12.6

Synthetic regression fixtures only; not independent malware validation.

| Metric | Measured |
|---|---:|
| tp | 70 |
| tn | 110 |
| fp | 0 |
| fn | 0 |
| precision | 1.0 |
| recall | 1.0 |
| accuracy | 1.0 |
| f1 | 1.0 |
| false_positive_rate | 0.0 |
| exact_rule_matches | 180 |
| total | 180 |
| unique_fixture_hashes | 112 |
| scan_total_ms | 25.48949932679534 |

| Rule | TP | TN | FP | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|
| Persistence_RunKey_Script | 13 | 167 | 0 | 0 | 1.0 | 1.0 |
| Persistence_Startup_Script | 13 | 167 | 0 | 0 | 1.0 | 1.0 |
| DLL_Process_Manipulation_Indicators | 13 | 167 | 0 | 0 | 1.0 | 1.0 |
| DLL_Dynamic_Resolution_Indicators | 13 | 167 | 0 | 0 | 1.0 | 1.0 |
| Webshell_PHP_Request_Execution | 14 | 166 | 0 | 0 | 1.0 | 1.0 |
| Webshell_ASPX_Process_Indicators | 13 | 167 | 0 | 0 | 1.0 | 1.0 |

## Exact-match failures

Full case results and hashes are in precision_results.json. Timing is local and excludes compilation. Repeated patterns and mixed fixtures do not constitute independent real-world samples. Matches require analyst review.