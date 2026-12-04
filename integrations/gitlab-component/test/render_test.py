# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
"""Independent version-validation cases; all digests are synthetic test values."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

RENDERER = Path(__file__).resolve().parents[1] / 'render.py'
DIGEST = 'sha256:' + 'a' * 64


class RenderVersionTests(unittest.TestCase):
    def test_invalid_versions_emit_no_yaml(self):
        cases = [
            ('unmapped version', '0.2.0', {'0.2.1': DIGEST}),
            ('empty requested version', '', {'0.2.0': DIGEST}),
            ('malformed requested version', 'latest', {'0.2.0': DIGEST}),
            ('empty mapping key', '0.2.0', {'0.2.0': DIGEST, '': DIGEST}),
            ('malformed mapping key', '0.2.0', {'0.2.0': DIGEST, 'latest': DIGEST}),
            ('YAML in mapping key', '0.2.0', {'0.2.0': DIGEST, '0.2.1:\ninjected': DIGEST}),
        ]
        with tempfile.TemporaryDirectory() as directory:
            mapping = Path(directory) / 'pins.json'
            for name, version, pins in cases:
                with self.subTest(name=name):
                    mapping.write_text(json.dumps(pins))
                    result = subprocess.run(
                        [sys.executable, str(RENDERER), version, str(mapping)],
                        capture_output=True, text=True, timeout=10,
                    )
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(result.stdout, '')
                    self.assertEqual(result.stderr,
                                     'component render: valid mapped version and release digests required\n')

    def test_malformed_requested_version_rejected_before_mapping_io(self):
        # Membership and key validation would otherwise mask removal of this check.
        main = runpy.run_path(str(RENDERER))['main']
        for version in ('', 'latest', '0.2', '0.2.0\n'):
            with self.subTest(version=version):
                stdout, stderr = StringIO(), StringIO()
                with patch.object(sys, 'argv', [str(RENDERER), version, 'pins.json']), \
                        patch.object(Path, 'stat', side_effect=AssertionError('mapping accessed')), \
                        redirect_stdout(stdout), redirect_stderr(stderr):
                    self.assertEqual(main(), 2)
                self.assertEqual(stdout.getvalue(), '')
                self.assertEqual(stderr.getvalue(),
                                 'component render: valid mapped version and release digests required\n')


if __name__ == '__main__':
    unittest.main()
