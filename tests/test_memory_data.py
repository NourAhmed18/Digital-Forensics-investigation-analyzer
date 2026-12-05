import unittest
from pathlib import Path

from yara_engine.scanner import YaraScanner


BASE_DIR = Path(__file__).resolve().parents[1]


class TestYaraMemoryData(unittest.TestCase):

    def setUp(self):
        rules_path = BASE_DIR / "yara_engine" / "rules"

        self.scanner = YaraScanner(rules_path)
        self.scanner.load_rules()

        self.positive_sample = (
            BASE_DIR / "tests" / "positive_sample.txt"
        )

        self.negative_sample = (
            BASE_DIR / "tests" / "negative_sample.txt"
        )

    def test_memory_data_detection(self):
        memory_data = self.positive_sample.read_bytes()

        result = self.scanner.scan_memory_data(memory_data)

        self.assertTrue(result["is_suspicious"])
        self.assertGreater(result["severity_score"], 0)
        self.assertGreater(result["confidence_score"], 0)
        self.assertEqual(result["source_type"], "memory_buffer")

    def test_memory_data_no_detection(self):
        memory_data = self.negative_sample.read_bytes()

        result = self.scanner.scan_memory_data(memory_data)

        self.assertFalse(result["is_suspicious"])
        self.assertEqual(result["severity_score"], 0)
        self.assertEqual(result["confidence_score"], 0)

    def test_empty_memory_data(self):
        result = self.scanner.scan_memory_data(b"")

        self.assertFalse(result["is_suspicious"])
        self.assertEqual(result["matches"], [])

    def test_invalid_memory_data_type(self):
        with self.assertRaises(TypeError):
            self.scanner.scan_memory_data("not bytes")

    def test_memory_data_without_loaded_rules(self):
        scanner = YaraScanner(
            BASE_DIR / "yara_engine" / "rules"
        )

        with self.assertRaises(RuntimeError):
            scanner.scan_memory_data(b"test data")

    def test_bytearray_memory_data(self):
        memory_data = bytearray(
            self.positive_sample.read_bytes()
        )

        result = self.scanner.scan_memory_data(memory_data)

        self.assertTrue(result["is_suspicious"])

    def test_memoryview_memory_data(self):
        memory_data = memoryview(
            self.positive_sample.read_bytes()
        )

        result = self.scanner.scan_memory_data(memory_data)

        self.assertTrue(result["is_suspicious"])


if __name__ == "__main__":
    unittest.main()
