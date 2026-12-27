# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
"""Exercise the shared MCP identity reference and its corrupt-vector control."""

import contextlib
import importlib.util
import io
import json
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

    def test_every_canonical_form_is_compared(self):
        """One changed byte in the canonical form of any vector, not only the first, fails the check."""
        original = (Path(__file__).parent / "vectors.json").read_text(encoding="utf-8")
        data = json.loads(original)

        def render():
            return json.dumps(data, ensure_ascii=False, indent=2) + "\n"

        # Rendering alone changes nothing, so a failure below comes from the changed byte.
        self.assertEqual(render(), original)
        vectors = data["launch_id"] + data["surface"]
        self.assertEqual(len(vectors), 39)
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "broken.json"
            for vector in vectors:
                with self.subTest(vector=vector["id"]):
                    canonical = vector["canonical"]
                    vector["canonical"] = canonical[:-1] + "]"
                    self.assertNotEqual(canonical, vector["canonical"])
                    target.write_text(render(), encoding="utf-8")
                    vector["canonical"] = canonical
                    result = subprocess.run([sys.executable, "-B", str(CHECKER), "--check", str(target)], capture_output=True, text=True, check=False, timeout=30)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn("differs from the reference computation", result.stderr)

    def test_corrupt_random_vector(self):
        """--check also fails when only random.json differs, for any changed vector."""
        driver = load_driver()
        original = driver.RANDOM_FILE.read_text(encoding="utf-8")
        for occurrence in (1, 200, 400):
            with self.subTest(occurrence=occurrence), tempfile.TemporaryDirectory() as directory:
                parts = original.split('"canonical": "{')
                broken = '"canonical": "{'.join(parts[:occurrence]) + '"canonical": "[' + '"canonical": "{'.join(parts[occurrence:])
                self.assertNotEqual(original, broken)
                driver.RANDOM_FILE = Path(directory) / "random.json"
                driver.RANDOM_FILE.write_text(broken, encoding="utf-8")
                errors = io.StringIO()
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(errors):
                    self.assertEqual(driver.main(["--check"]), 1)
                self.assertIn("random.json differs from the reference computation", errors.getvalue())

    def test_renamed_reference_name(self):
        """A reference without a name the driver uses is refused with that name in the message."""
        driver = load_driver()
        source = driver.REFERENCE.read_text(encoding="utf-8")
        for name, definition in (("launch_id", "def launch_id("), ("surface", "def surface("),
                                 ("LAUNCH_VECTORS", "LAUNCH_VECTORS = ["), ("SURFACE_VECTORS", "SURFACE_VECTORS = [")):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                self.assertEqual(source.count("\n" + definition), 1)
                renamed = Path(directory) / "mcpid_ref.py"
                renamed.write_text(source.replace("\n" + definition, "\n" + definition.replace(name, "renamed")), encoding="utf-8")
                with self.assertRaisesRegex(SystemExit, f"does not define {name}$"):
                    driver.load_reference(renamed)

    def test_changed_masked_input(self):
        """The restored paths replace masked values only: any other value is refused."""
        driver = load_driver()
        self.assertEqual(driver.restore("home-binary", ("command",), "~"), "/home/alice/bin/company-mcp-server")
        with self.assertRaisesRegex(SystemExit, "home-binary"):
            driver.restore("home-binary", ("command",), "/usr/bin/other")


def load_driver():
    spec = importlib.util.spec_from_file_location("mcpid_driver", CHECKER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


if __name__ == "__main__":
    unittest.main(verbosity=2)
