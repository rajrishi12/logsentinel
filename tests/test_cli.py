import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]


def invoke(*args):
    return subprocess.run([sys.executable, "-m", "logsentinel", *args], cwd=ROOT,
                          capture_output=True, text=True, timeout=10)


class CLITests(unittest.TestCase):
    def test_sample_json_report(self):
        proc = invoke("examples/synthetic.jsonl", "--format", "json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["alert_count"], 4)
        self.assertEqual(report["input"]["rejected_rows"], 2)
        self.assertEqual(report["input"]["valid_rows"], 14)

    def test_sample_text_report(self):
        proc = invoke("examples/synthetic.jsonl")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("LOGSENTINEL", proc.stdout)
        self.assertIn("Mitigation:", proc.stdout)

    def test_missing_file_and_bad_config(self):
        proc = invoke("/not-present/private-name.jsonl")
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("private-name", proc.stderr)
        proc = invoke("examples/synthetic.jsonl", "--window-minutes", "0")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("window_minutes", proc.stderr)


if __name__ == "__main__":
    unittest.main()
