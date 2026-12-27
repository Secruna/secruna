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
ONLINE = ROOT / "integrations/circleci-orb/test/validate_test.sh"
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

    def run_tool(self, mode, identity="circleci 1.23.0 (0a1b2c3)", **extra):
        """Run tool.sh with a stub CLI; return the result and what each CLI call received."""
        with tempfile.TemporaryDirectory() as work:
            stub, log = Path(work) / "circleci", Path(work) / "calls"
            stub.write_text('#!/bin/sh\n'
                            'printf "%s|%s|%s|%s|%s|%s\\n" "$*" "${CIRCLE_TOKEN-unset}" "${HOME-}" "${XDG_CONFIG_HOME-}" '
                            '"${CIRCLE_URL-unset}${CIRCLECI_CLI_HOST-unset}${CIRCLECI_CLI_TOKEN-unset}" '
                            '"${CIRCLECI_CLI_TELEMETRY_OPTOUT-unset}${DO_NOT_TRACK-unset}" >> "$CALLS"\n'
                            'if [ "$1" = version ]; then printf "%s\\n" "$FAKE_IDENTITY"; exit 0; fi\n'
                            'echo done\n')
            stub.chmod(0o755)
            env = dict({"PATH": work + os.pathsep + os.environ["PATH"], "LC_ALL": "C", "TMPDIR": work,
                        "CALLS": str(log), "HOME": "/developer", "XDG_CONFIG_HOME": "/developer/.config",
                        "FAKE_IDENTITY": identity}, **extra)
            result = subprocess.run(["sh", str(TOOL), mode, "input"], text=True, capture_output=True,
                                    env=env, timeout=10)
            calls = [line.split("|") for line in log.read_text().splitlines()] if log.exists() else []
            return result, calls

    def test_tool_accepts_only_the_pinned_cli_release(self):
        good = "circleci 1.23.0 (0a1b2c3)"
        for identity, want in ((good, 0), ("circleci 1.23.0 (" + "0a1b2c3d" * 5 + ")", 0),
                               ("circleci 1.23.0", 2), ("circleci 1.23.0 ()", 2), ("circleci 1.23.0 (0a1b2c)", 2),
                               ("circleci 1.23.0 (" + "a" * 41 + ")", 2), ("circleci 1.23.0 (unknown)", 2),
                               ("circleci 1.23.0 (0A1B2C3)", 2), (good + " extra", 2), (good + "\n" + good, 2),
                               ("circleci 1.23.1 (0a1b2c3)", 2), ("circleci 1.23.0-rc1 (0a1b2c3)", 2),
                               ("1.23.0 (0a1b2c3)", 2), ("0.1.31151+591d7b2 (homebrew)", 2), ("", 2)):
            with self.subTest(identity=identity):
                result, calls = self.run_tool("pack", identity)
                self.assertEqual(result.returncode, want, result.stderr)
                self.assertEqual(result.stdout, "done\n" if want == 0 else "")
                self.assertEqual([call[0] for call in calls],
                                 ["version", "orb pack input"] if want == 0 else ["version"])

    def test_only_validate_receives_the_token_and_no_call_the_developer_configuration(self):
        inherited = {"CIRCLE_TOKEN": "fixture-value", "CIRCLECI_CLI_TOKEN": "other-value",
                     "CIRCLE_URL": "https://example.com", "CIRCLECI_CLI_HOST": "https://example.com"}
        for mode, token in (("pack", "unset"), ("validate", "fixture-value")):
            with self.subTest(mode=mode):
                result, calls = self.run_tool(mode, **inherited)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual([call[:2] for call in calls], [["version", "unset"], [f"orb {mode} input", token]])
                for call in calls:
                    self.assertTrue(call[2] and call[3])
                    self.assertNotIn("/developer", call[2] + call[3])
                    self.assertEqual(call[4], "unset" * 3)
                    self.assertEqual(call[5], "11", "telemetry opt-out")
                self.assertNotIn("-value", result.stdout + result.stderr)

    def test_validate_without_a_token_is_refused_before_the_cli_runs(self):
        for extra in ({}, {"CIRCLE_TOKEN": ""}, {"CIRCLECI_CLI_TOKEN": "other-value"}):
            with self.subTest(env=extra):
                result, calls = self.run_tool("validate", **extra)
                self.assertEqual((result.returncode, calls), (2, []))
                self.assertIn("validate needs CIRCLE_TOKEN", result.stderr)

    def test_a_token_never_reaches_a_cli_that_is_not_the_pinned_release(self):
        result, calls = self.run_tool("validate", "0.1.31151+591d7b2", CIRCLE_TOKEN="fixture-value")
        self.assertEqual(result.returncode, 2)
        self.assertEqual([call[:2] for call in calls], [["version", "unset"]])

    def test_online_check_without_a_token_does_not_pass(self):
        result = subprocess.run(["sh", str(ONLINE)], text=True, capture_output=True,
                                env={"PATH": os.environ["PATH"], "LC_ALL": "C"}, timeout=10)
        self.assertEqual((result.returncode, result.stdout), (2, ""))
        self.assertIn("NOT ASSESSED: CIRCLE_TOKEN is not set", result.stderr)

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
