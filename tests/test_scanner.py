
import unittest
import sys
import shutil
import tempfile
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE_DIR))

from yara_engine.scanner import YaraScanner


class TestYaraScanner(unittest.TestCase):

    def setUp(self):
        rules_dir = BASE_DIR / "yara_engine" / "rules"

        self.positive_sample = (
            Path(__file__).parent / "positive_sample.txt"
        )

        self.negative_sample = (
            Path(__file__).parent / "negative_sample.txt"
        )

        self.scanner = YaraScanner(rules_dir)
        self.scanner.load_rules()

        self.memory_marker = b"DIGITAL_FORENSICS_TEST_MARKER"

    # ---------------- File Scanning Tests ----------------

    def test_positive_sample_detection(self):
        result = self.scanner.scan_file(self.positive_sample)

        self.assertTrue(result["is_suspicious"])
        self.assertTrue(
            any(
                match["rule"] == "Digital_Forensics_Test_Rule"
                for match in result["matches"]
            )
        )

    def test_negative_sample_no_detection(self):
        result = self.scanner.scan_file(self.negative_sample)

        self.assertFalse(result["is_suspicious"])
        self.assertEqual(len(result["matches"]), 0)

    # ---------------- Memory Dump Tests ----------------

    def test_memory_dump_detection(self):
        result = self.scanner.scan_memory_dump(
            self.positive_sample
        )

        self.assertTrue(result["is_suspicious"])

    def test_memory_dump_negative_detection(self):
        result = self.scanner.scan_memory_dump(
            self.negative_sample
        )

        self.assertFalse(result["is_suspicious"])

    def test_memory_dump_not_found(self):
        with self.assertRaises(FileNotFoundError):
            self.scanner.scan_memory_dump(
                BASE_DIR / "tests" / "missing_memory.dump"
            )

    # ---------------- Scoring Tests ----------------

    def test_severity_score(self):
        result = self.scanner.scan_file(self.positive_sample)

        self.assertEqual(result["severity_score"], 1)

    def test_confidence_score(self):
        result = self.scanner.scan_file(self.positive_sample)

        self.assertEqual(result["confidence_score"], 50)

    # ---------------- Directory Scanning Tests ----------------

    def test_scan_directory(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            test_dir = Path(temp_dir)

            shutil.copy(
                self.positive_sample,
                test_dir / "positive.txt"
            )

            shutil.copy(
                self.negative_sample,
                test_dir / "negative.txt"
            )

            result = self.scanner.scan_directory(test_dir)

            self.assertEqual(result["files_scanned"], 2)
            self.assertEqual(result["suspicious_count"], 1)
            self.assertEqual(len(result["results"]), 2)

    def test_scan_empty_directory(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            result = self.scanner.scan_directory(temp_dir)

            self.assertEqual(result["files_scanned"], 0)
            self.assertEqual(result["suspicious_count"], 0)

    def test_scan_directory_not_found(self):
        with self.assertRaises(NotADirectoryError):
            self.scanner.scan_directory(
                BASE_DIR / "missing_directory"
            )

    # ---------------- Memory Data Tests ----------------

    def test_scan_memory_data_detection(self):
        result = self.scanner.scan_memory_data(
            self.memory_marker
        )

        self.assertTrue(result["is_suspicious"])
        self.assertGreater(len(result["matches"]), 0)
        self.assertEqual(result["source_type"], "memory_buffer")

    def test_scan_memory_data_negative(self):
        data = b"Normal harmless memory data"

        result = self.scanner.scan_memory_data(data)

        self.assertFalse(result["is_suspicious"])
        self.assertEqual(result["matches"], [])

    def test_scan_memory_data_empty(self):
        result = self.scanner.scan_memory_data(b"")

        self.assertFalse(result["is_suspicious"])
        self.assertEqual(result["severity_score"], 0)
        self.assertEqual(result["confidence_score"], 0)

    def test_scan_memory_data_invalid_type(self):
        with self.assertRaises(TypeError):
            self.scanner.scan_memory_data("not bytes")

    def test_scan_memory_data_without_rules(self):
        scanner = YaraScanner(self.scanner.rules_path)

        with self.assertRaises(RuntimeError):
            scanner.scan_memory_data(self.memory_marker)

    def test_scan_memory_data_bytearray(self):
        data = bytearray(self.memory_marker)

        result = self.scanner.scan_memory_data(data)

        self.assertTrue(result["is_suspicious"])

    def test_scan_memory_data_memoryview(self):
        data = memoryview(self.memory_marker)

        result = self.scanner.scan_memory_data(data)

        self.assertTrue(result["is_suspicious"])

    def test_scan_memory_data_source_name(self):
        result = self.scanner.scan_memory_data(
            self.memory_marker,
            source_name="acquired_memory"
        )

        self.assertEqual(result["source"], "acquired_memory")

    def test_scan_memory_data_severity_score(self):
        result = self.scanner.scan_memory_data(
            self.memory_marker
        )

        self.assertEqual(result["severity_score"], 1)

    def test_scan_memory_data_confidence_score(self):
        result = self.scanner.scan_memory_data(
            self.memory_marker
        )

        self.assertEqual(result["confidence_score"], 50)

    def test_scan_memory_data_empty_source_name(self):
        with self.assertRaises(ValueError):
            self.scanner.scan_memory_data(
                self.memory_marker,
                source_name=""
            )

    def test_scan_memory_data_invalid_source_name(self):
        with self.assertRaises(ValueError):
            self.scanner.scan_memory_data(
                self.memory_marker,
                source_name=None
            )

    def test_scan_memory_data_detection(self):
        result = self.scanner.scan_memory_data(
            b"DIGITAL_FORENSICS_TEST_MARKER"
        )
        self.assertTrue(result["is_suspicious"])
        self.assertGreater(len(result["matches"]), 0)

    def test_scan_memory_data_negative(self):
        result = self.scanner.scan_memory_data(
            b"Normal harmless memory data"
        )
        self.assertFalse(result["is_suspicious"])
        self.assertEqual(result["matches"], [])

    def test_scan_memory_data_empty(self):
        result = self.scanner.scan_memory_data(b"")
        self.assertFalse(result["is_suspicious"])

    def test_scan_memory_data_invalid_type(self):
        with self.assertRaises(TypeError):
            self.scanner.scan_memory_data("not bytes")

    def test_scan_memory_data_without_rules(self):
        scanner = YaraScanner(self.scanner.rules_path)
        with self.assertRaises(RuntimeError):
            scanner.scan_memory_data(
                b"DIGITAL_FORENSICS_TEST_MARKER"
            )

    def test_scan_memory_data_bytearray(self):
        result = self.scanner.scan_memory_data(
            bytearray(b"DIGITAL_FORENSICS_TEST_MARKER")
        )
        self.assertTrue(result["is_suspicious"])

    def test_scan_memory_data_memoryview(self):
        result = self.scanner.scan_memory_data(
            memoryview(b"DIGITAL_FORENSICS_TEST_MARKER")
        )
        self.assertTrue(result["is_suspicious"])



if __name__ == "__main__":
    unittest.main()
