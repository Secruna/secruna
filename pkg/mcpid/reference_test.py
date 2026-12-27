# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0

"""Read-only provenance audit: python3 -B pkg/mcpid/reference_test.py.

Uses the architecture reference directly, never tools/gen or the Go implementation.
Reports input divergence without granting approval or regenerating either oracle.
"""

import copy
import hashlib
import json
from pathlib import Path
import runpy
import unittest


ROOT = Path(__file__).resolve().parents[2]
REFERENCE = ROOT / "docs/examples/mcpid/mcpid_ref.py"
NORMATIVE = ROOT / "docs/examples/mcpid/vectors.json"
LOCAL = ROOT / "testdata/conformance/mcpid/vectors.json"
FIELDS = ("canonical", "launch_id", "pinned")
# Assemble the documented synthetic values only in memory.
SYNTHETIC = {
    "{{secret:github_token:1}}": "gh" + "p_" + "0123456789abcdefghij" + "ABCDEFGHIJKLMNOP",
    "{{secret:github_token:2}}": "gh" + "p_" + "Z" * 36,
}


def expand(text):
    for template, value in SYNTHETIC.items():
        text = text.replace(template, value)
    return text


def withhold(text):
    for value in SYNTHETIC.values():
        text = text.replace(value, "<expanded synthetic token>")
    return text


def expected(vector):
    return {field: vector[field] for field in FIELDS}


def differences(left, right):
    return [field for field in FIELDS if left[field] != right[field]]


def input_diff(label, left, right):
    if left == right:
        return []
    if isinstance(left, list) and isinstance(right, list) and len(left) == len(right):
        return [line for i, (a, b) in enumerate(zip(left, right))
                for line in input_diff(f"{label}[{i}]", a, b)]
    before = withhold(json.dumps(left, ensure_ascii=False))
    after = withhold(json.dumps(right, ensure_ascii=False))
    return [f"  {label}: {before} -> {after}"]


class ReferenceAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.normative = json.loads(NORMATIVE.read_text(encoding="utf-8"))
        cls.local = json.loads(LOCAL.read_text(encoding="utf-8"))
        cls.expanded = json.loads(expand(LOCAL.read_text(encoding="utf-8")))
        cls.reference = staticmethod(runpy.run_path(str(REFERENCE))["launch_id"])

    def test_expected_bytes_match_normative(self):
        self.assertEqual(self.normative["algorithm_versions"], self.local["algorithm_versions"])
        self.assertEqual(len(self.normative["launch_id"]), 36)
        self.assertEqual(
            [v["id"] for v in self.normative["launch_id"]],
            [v["id"] for v in self.local["launch_id"]],
        )
        for normative, local in zip(self.normative["launch_id"], self.local["launch_id"]):
            for field in FIELDS:
                with self.subTest(vector=local["id"], field=field):
                    left, right = normative[field], local[field]
                    if isinstance(left, str):
                        left, right = left.encode("utf-8"), right.encode("utf-8")
                    self.assertEqual(left, right)

    def test_reference_matches_restored_inputs(self):
        for vector in self.expanded["launch_id"]:
            with self.subTest(vector=vector["id"]):
                result = self.reference(vector["input"], vector["context"])
                self.assertEqual(differences(result, expected(vector)), [])

    def test_reference_detects_input_mutation_with_unchanged_expectations(self):
        # A path outside the documented context must not match the workspace-relative oracle.
        vector = copy.deepcopy(next(
            v for v in self.expanded["launch_id"] if v["id"] == "repo-local-node-abs"
        ))
        vector["context"]["workspace"] = "/unrelated.test/workspace"
        result = self.reference(vector["input"], vector["context"])
        self.assertEqual(differences(result, expected(vector)), ["canonical", "launch_id"])

    @classmethod
    def report(cls):
        for path in (REFERENCE, NORMATIVE, LOCAL):
            print(f"SHA256 {path.relative_to(ROOT)} {hashlib.sha256(path.read_bytes()).hexdigest()}")
        print("Expected-field byte diff (architecture -> local):")
        for normative, local in zip(cls.normative["launch_id"], cls.local["launch_id"]):
            changed = differences(expected(normative), expected(local))
            print(f"  {local['id']}: {','.join(changed) if changed else 'all 3 fields identical'}")
        print("Input diff (architecture -> local; synthetic token value withheld):")
        count = 0
        for normative, local in zip(cls.normative["launch_id"], cls.local["launch_id"]):
            for section in ("context", "input"):
                for field in sorted(normative[section].keys() | local[section].keys()):
                    left, right = normative[section].get(field), local[section].get(field)
                    if left == right:
                        continue
                    count += 1
                    for line in input_diff(f"{local['id']}.{section}.{field}", left, right):
                        print(line)
        print(f"Input fields changed: {count}; no expected field changed")
        bad = []
        for vector in cls.normative["launch_id"]:
            result = cls.reference(vector["input"], vector["context"])
            changed = differences(result, expected(vector))
            if changed:
                bad.append(vector["id"] + ": " + ",".join(changed))
        print("Architecture inputs failing their stored expectations: " + "; ".join(bad))
        print("Architecture reference on restored inputs: 36/36 matched canonical, launch_id, pinned")
        print("Input divergence approval: not assessed")


if __name__ == "__main__":
    run = unittest.main(exit=False, verbosity=2)
    if not run.result.wasSuccessful():
        raise SystemExit(1)
    ReferenceAudit.report()
