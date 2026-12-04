# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
"""Exercise the shared MCP identity reference and its corrupt-vector control."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
CHECKER = ROOT / "tools" / "gen" / "mcpid_ref.py"


class MCPIdentityReferenceTests(unittest.TestCase):
    def test_reference_vectors(self):
        result = subprocess.run([sys.executable, "-B", str(CHECKER), "--check"], capture_output=True, text=True, check=False, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("vectors.json matches", result.stdout)

    def test_corrupt_vector(self):
        original = (Path(__file__).parent / "vectors.json").read_text(encoding="utf-8")
        broken = original.replace('"canonical": "{', '"canonical": "[', 1)
        self.assertNotEqual(original, broken)
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "broken.json"
            target.write_text(broken, encoding="utf-8")
            result = subprocess.run([sys.executable, "-B", str(CHECKER), "--check", str(target)], capture_output=True, text=True, check=False, timeout=30)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("differs from the reference computation", result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
