# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
"""Exercise pre-scan failures without a scanner or a CI service."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "integrations/circleci-orb/src/scripts/scan.sh"


class StatusTest(unittest.TestCase):
    def test_usage_error_is_deferred_only_for_the_orb(self):
        (ROOT / ".cache").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / ".cache") as work:
            for deferred, want in (("", 2), ("1", 0)):
                with self.subTest(deferred=deferred):
                    result = subprocess.run(
                        ["sh", str(SCRIPT)], cwd=work, text=True, capture_output=True,
                        env={"PATH": os.environ["PATH"], "LC_ALL": "C",
                             "SECRUNA_PATH": "", "SECRUNA_DEFER_EXIT": deferred}, timeout=10)
                    self.assertIn("CircleCI: path is required", result.stderr)
                    self.assertEqual(result.returncode, want)
                    if deferred:
                        self.assertEqual((Path(work) / ".secruna-orb-status").read_text(), "2\n")


if __name__ == "__main__":
    unittest.main()
