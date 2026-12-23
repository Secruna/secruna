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
TOOL = ROOT / "integrations/circleci-orb/tool.sh"
HARNESS = ROOT / "integrations/ci/test/fixtures/circleci_orb.py"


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

    def test_tool_accepts_only_the_pinned_cli_release(self):
        with tempfile.TemporaryDirectory() as work:
            stub = Path(work) / "circleci"
            stub.write_text('#!/bin/sh\nif [ "$2" = version ]; then printf "%s\\n" "$FAKE_IDENTITY"; exit 0; fi\n'
                            'echo packed\n')
            stub.chmod(0o755)
            env = {"PATH": work + os.pathsep + os.environ["PATH"], "LC_ALL": "C", "TMPDIR": work}
            for identity, want in (("0.1.31151+591d7b2 (homebrew)", 0), ("0.1.31151+591d7b2 (release)", 0),
                                   ("0.1.31151+591d7b2", 0), ("0.1.31151", 2), ("0.1.31151+evil", 2),
                                   ("0.1.31151 anything", 2), ("0.1.31151+591d7b2 (homebrew) extra", 2),
                                   ("0.1.31151+591d7b2\n0.1.31151+591d7b2", 2), ("0.1.31152+591d7b2", 2)):
                with self.subTest(identity=identity):
                    result = subprocess.run(["sh", str(TOOL), "pack", work], text=True, capture_output=True,
                                            env=dict(env, FAKE_IDENTITY=identity), timeout=10)
                    self.assertEqual(result.returncode, want, result.stderr)
                    self.assertEqual(result.stdout, "packed\n" if want == 0 else "")

    def test_harness_refuses_to_run_without_assertions(self):
        for flags, extra in ((["-O"], {}), ([], {"PYTHONOPTIMIZE": "1"})):
            with self.subTest(flags=flags, env=extra):
                result = subprocess.run(["python3", *flags, str(HARNESS), "local", "/nonexistent"], text=True,
                                        capture_output=True, env=dict(PATH=os.environ["PATH"], **extra), timeout=10)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("assertions are disabled", result.stderr)
        entry = (ROOT / "integrations/ci/test/circleci_orb_test.sh").read_text()
        self.assertEqual(entry.count("python3 -I "), 2)
        self.assertNotRegex(entry, r"python3 (?!-I )")


if __name__ == "__main__":
    unittest.main()
