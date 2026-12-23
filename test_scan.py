import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCAN_SCRIPT = Path(__file__).with_name("scan.py").resolve()


class ScanTest(unittest.TestCase):
    def run_scan(self, source=None, **settings):
        with tempfile.TemporaryDirectory() as workspace:
            root = Path(workspace)
            if source is not None:
                (root / "sample.py").write_text(source, encoding="utf-8")
            output_path = root / "output.txt"
            env = {
                key: value for key, value in os.environ.items()
                if not key.startswith("SPIDERCOB_") and key != "GITHUB_STEP_SUMMARY"
            }
            env.update(settings, GITHUB_OUTPUT=str(output_path))
            result = subprocess.run(
                [sys.executable, str(SCAN_SCRIPT)],
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertTrue(output_path.exists(), result.stdout + result.stderr)
            outputs = dict(
                line.split("=", 1)
                for line in output_path.read_text(encoding="utf-8").splitlines()
            )
            return result, outputs

    def test_code_finding_blocks_the_scan(self):
        result, outputs = self.run_scan(
            '\nkey = "AKIAIOSFODNN7EXAMPLE"\n', SPIDERCOB_SCAN_TYPE="code"
        )

        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("::error file=sample.py,line=2::[SpiderCob] aws_access_key", result.stdout)
        self.assertEqual(outputs["findings_count"], "1")
        self.assertEqual(outputs["risk_level"], "CRITICAL")
        self.assertEqual(outputs["verdict"], "BLOCK")

    def test_dlp_finding_below_threshold_reports_review(self):
        result, outputs = self.run_scan(
            '\nemail = "someone@example.com"\n', SPIDERCOB_SCAN_TYPE="dlp"
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("::warning file=sample.py,line=2::[SpiderCob] email", result.stdout)
        self.assertEqual(outputs["findings_count"], "1")
        self.assertEqual(outputs["risk_level"], "MEDIUM")
        self.assertEqual(outputs["verdict"], "REVIEW")

    def test_empty_workspace_allows_default_scan(self):
        result, outputs = self.run_scan()

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Scanning 0 files", result.stdout)
        self.assertEqual(outputs, {
            "findings_count": "0",
            "risk_level": "NONE",
            "verdict": "ALLOW",
            "compliance_alerts": "None",
        })
