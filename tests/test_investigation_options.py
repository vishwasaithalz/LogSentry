"""Regression tests for configurable offline investigation thresholds."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

SAMPLE = Path(__file__).resolve().parents[1] / "samples" / "security-events.json"

def run(*args):
    return subprocess.run([sys.executable, "-m", "logsentry", str(SAMPLE), *args],
                          capture_output=True, text=True, timeout=20)

class InvestigationOptionTests(unittest.TestCase):
    def test_invalid_threshold_is_rejected(self):
        result = run("--investigate", "--failure-threshold", "0")
        self.assertEqual(result.returncode, 2)
        self.assertIn("positive integers", result.stderr)

    def test_invalid_window_is_rejected(self):
        result = run("--investigate", "--window-minutes", "-1")
        self.assertEqual(result.returncode, 2)

    def test_custom_threshold_in_json_report(self):
        result = run("--investigate", "--failure-threshold", "2",
                     "--window-minutes", "30", "--format", "json")
        self.assertEqual(result.returncode, 0)
        self.assertIn("investigation", json.loads(result.stdout))

if __name__ == "__main__":
    unittest.main()
