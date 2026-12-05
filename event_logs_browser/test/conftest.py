"""Skip Windows-only integration scripts when not running on Windows.

Several files here (test_vss*.py, test_firefox_vss_integration.py, ...) perform a
real Volume Shadow Copy acquisition at import time, which crashes pytest
collection on Linux/macOS and in CI.
"""

import sys

collect_ignore_glob = [] if sys.platform == "win32" else [
    "test_vss*.py",
    "test_firefox_vss_integration.py",
    "test_firefox_all.py",
    "test_chrome.py",
    "test_event_logs.py",
]
