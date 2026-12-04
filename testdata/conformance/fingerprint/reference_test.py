# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
"""Exercise the reference checker, including a corrupt-vector negative control."""

import contextlib
import importlib.util
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("fingerprint_vectors", HERE / "gen_vectors.py")
GENERATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GENERATOR)


class FingerprintReferenceTests(unittest.TestCase):
    def test_reference_vectors(self):
        with patch.object(sys, "argv", ["gen_vectors.py", "--check"]):
            self.assertEqual(GENERATOR.main(), 0)

    def test_corrupt_vector(self):
        original = (HERE / "vectors.jsonl").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            (target / "vectors.jsonl").write_text(original.replace('"fingerprint":"sha256:', '"fingerprint":"broken:', 1), encoding="utf-8")
            with patch.object(GENERATOR, "HERE", target), patch.object(sys, "argv", ["gen_vectors.py", "--check"]):
                with contextlib.redirect_stderr(io.StringIO()) as errors:
                    self.assertEqual(GENERATOR.main(), 1)
                self.assertIn("differs from the reference implementation", errors.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)
