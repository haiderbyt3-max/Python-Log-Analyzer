
import unittest
import tempfile
from pathlib import Path

from log_analyzer import LogAnalyzer


class TestLogAnalyzer(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.log_file = Path(self.temp_dir.name) / "test.log"

        self.log_file.write_text(
            "INFO System started\n"
            "WARNING High memory usage\n"
            "ERROR Database failed\n"
            "CRITICAL System failure\n"
            "DEBUG Debug information\n"
            "WARNING Failed login attempt\n"
            "ERROR Authentication failed\n"
            "WARNING Unauthorized access detected\n",
            encoding="utf-8"
        )

        self.analyzer = LogAnalyzer(self.log_file)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_read_logs(self):
        logs = self.analyzer.read_logs()
        self.assertEqual(len(logs), 8)

    def test_log_level_count(self):
        self.analyzer.read_logs()
        self.analyzer.analyze_logs()

        self.assertEqual(self.analyzer.level_counts["INFO"], 1)
        self.assertEqual(self.analyzer.level_counts["WARNING"], 3)
        self.assertEqual(self.analyzer.level_counts["ERROR"], 2)
        self.assertEqual(self.analyzer.level_counts["CRITICAL"], 1)
        self.assertEqual(self.analyzer.level_counts["DEBUG"], 1)

    def test_failed_login_detection(self):
        self.analyzer.read_logs()
        self.analyzer.analyze_logs()

        self.assertEqual(len(self.analyzer.failed_logins), 2)

    def test_suspicious_event_detection(self):
        self.analyzer.read_logs()
        self.analyzer.analyze_logs()

        self.assertEqual(len(self.analyzer.suspicious_logs), 1)

    def test_missing_file(self):
        missing_file = Path(self.temp_dir.name) / "missing.log"
        analyzer = LogAnalyzer(missing_file)

        with self.assertRaises(FileNotFoundError):
            analyzer.read_logs()

    def test_empty_log_file(self):
        empty_file = Path(self.temp_dir.name) / "empty.log"
        empty_file.write_text("", encoding="utf-8")

        analyzer = LogAnalyzer(empty_file)
        analyzer.read_logs()
        analyzer.analyze_logs()

        self.assertEqual(len(analyzer.logs), 0)
        self.assertEqual(len(analyzer.level_counts), 0)


if __name__ == "__main__":
    unittest.main()
