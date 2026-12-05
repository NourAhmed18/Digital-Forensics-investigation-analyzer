
import yara
from pathlib import Path


class YaraScanner:

    SEVERITY_SCORES = {
        "low": 1,
        "medium": 2,
        "high": 3,
        "critical": 4
    }

    CONFIDENCE_SCORES = {
        "low": 40,
        "medium": 70,
        "high": 90
    }

    def __init__(self, rules_path=None):

        if rules_path is None:
            rules_path = Path(__file__).parent / "rules"

        self.rules_path = Path(rules_path)
        self.rules = None

    def load_rules(self):
        """Load YARA rules from the rules directory."""

        if not self.rules_path.is_dir():
            raise FileNotFoundError(
                f"Rules directory not found: {self.rules_path}"
            )

        rule_files = sorted(
            list(self.rules_path.glob("*.yar")) +
            list(self.rules_path.glob("*.yara"))
        )

        if not rule_files:
            raise FileNotFoundError("No YARA rule files found.")

        self.rules = yara.compile(
            filepaths={
                f"rule_{index}": str(path)
                for index, path in enumerate(rule_files)
            }
        )

        return True

    def _get_confidence_score(self, confidence):
        """Convert confidence metadata into a numeric score."""

        if confidence is None:
            return 50

        if isinstance(confidence, (int, float)):
            return max(0, min(100, int(confidence)))

        value = str(confidence).lower()

        if value in self.CONFIDENCE_SCORES:
            return self.CONFIDENCE_SCORES[value]

        try:
            return max(0, min(100, int(float(value))))
        except ValueError:
            return 50

    def _scan_path(self, file_path):
        """Scan a file and calculate severity and confidence scores."""

        if self.rules is None:
            raise RuntimeError("Load YARA rules before scanning.")

        file_path = Path(file_path)

        if not file_path.is_file():
            raise FileNotFoundError(
                f"File not found: {file_path}"
            )

        matches = self.rules.match(str(file_path))
        formatted_matches = []

        for match in matches:
            metadata = dict(match.meta)

            severity = str(
                metadata.get("severity", "unknown")
            ).lower()

            severity_score = self.SEVERITY_SCORES.get(
                severity, 0
            )

            confidence_score = self._get_confidence_score(
                metadata.get("confidence")
            )

            formatted_matches.append({
                "rule": match.rule,
                "tags": list(match.tags),
                "meta": metadata,
                "severity_score": severity_score,
                "confidence_score": confidence_score
            })

        return {
            "file": str(file_path),
            "matches": formatted_matches,
            "is_suspicious": bool(formatted_matches),
            "severity_score": max(
                (item["severity_score"] for item in formatted_matches),
                default=0
            ),
            "confidence_score": max(
                (item["confidence_score"] for item in formatted_matches),
                default=0
            )
        }

    def scan_file(self, file_path):
        """Scan a regular file using YARA rules."""

        return self._scan_path(file_path)

    def scan_memory_dump(self, memory_path):
        """
        Scan an acquired memory dump using YARA rules.

        The acquired dump is scanned as a file.
        This method does not acquire live system memory.
        """

        return self._scan_path(memory_path)

    def scan_memory_data(self, memory_data, source_name="memory_buffer"):
        """
        Scan already acquired memory data directly from bytes.

        This method does not acquire live system memory.
        """

        if self.rules is None:
            raise RuntimeError("Load YARA rules before scanning.")

        if not isinstance(memory_data, (bytes, bytearray, memoryview)):
            raise TypeError(
                "Memory data must be bytes, bytearray, or memoryview."
            )

        if not isinstance(source_name, str) or not source_name.strip():
            raise ValueError(
                "Source name must be a non-empty string."
            )

        memory_data = bytes(memory_data)

        matches = self.rules.match(data=memory_data)
        formatted_matches = []

        for match in matches:
            metadata = dict(match.meta)

            severity = str(
                metadata.get("severity", "unknown")
            ).lower()

            severity_score = self.SEVERITY_SCORES.get(
                severity, 0
            )

            confidence_score = self._get_confidence_score(
                metadata.get("confidence")
            )

            formatted_matches.append({
                "rule": match.rule,
                "tags": list(match.tags),
                "meta": metadata,
                "severity_score": severity_score,
                "confidence_score": confidence_score
            })

        return {
            "source": source_name,
            "source_type": "memory_buffer",
            "matches": formatted_matches,
            "is_suspicious": bool(formatted_matches),
            "severity_score": max(
                (item["severity_score"] for item in formatted_matches),
                default=0
            ),
            "confidence_score": max(
                (item["confidence_score"] for item in formatted_matches),
                default=0
            )
        }

    def scan_directory(self, directory_path):
        """
        Recursively scan all files inside a directory.

        Returns individual results for every scanned file.
        """

        if self.rules is None:
            raise RuntimeError("Load YARA rules before scanning.")

        directory_path = Path(directory_path)

        if not directory_path.is_dir():
            raise NotADirectoryError(
                f"Directory not found: {directory_path}"
            )

        files = sorted(
            path for path in directory_path.rglob("*")
            if path.is_file()
        )

        results = [
            self._scan_path(file_path)
            for file_path in files
        ]

        suspicious_files = [
            result for result in results
            if result["is_suspicious"]
        ]

        return {
            "directory": str(directory_path),
            "files_scanned": len(results),
            "suspicious_count": len(suspicious_files),
            "results": results
        }


