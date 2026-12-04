#!/usr/bin/env python3
"""Policy schema checker (policy-language A.14, RR-45).

Checks, with JSON Schema draft 2020-12:
  1. every schemas/*.schema.json is itself a valid draft 2020-12 schema;
  2. every examples/policy/*.yaml validates against schemas/policy-v1.schema.json;
  3. every examples/policy/decision-*.json validates against schemas/decision-v1.schema.json;
  4. every examples/policy/rejected/*.yaml is REJECTED, and for the reason its header names
     (`# expect: <validator keyword> at <JSON pointer of the failing instance>`).
Semantic checks (layer rules, POL-E0nn lints, embedded tests) belong to `secruna guard validate`; the schema-valid,
semantically invalid example 08c is therefore counted as OK here.

Usage: python check_policy.py [<docs directory>]   (default: two levels above this file)
Needs: jsonschema, pyyaml.  Exit status 0 when every check passes, 1 otherwise."""
import json
import re
import sys
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator


def pointer(path):
    return "/" + "/".join(str(p) for p in path) if path else "/"


def main(argv):
    arch = Path(argv[1]).resolve() if len(argv) > 1 else Path(__file__).resolve().parents[2]
    schemas, ex = arch / "schemas", arch / "examples" / "policy"
    failures, ok, rejected = 0, 0, 0
    for f in sorted(schemas.glob("*.schema.json")):
        try:
            Draft202012Validator.check_schema(json.loads(f.read_text(encoding="utf-8")))
        except Exception as e:  # noqa: BLE001 - report every kind of failure
            failures += 1
            print(f"SCHEMA INVALID {f.name}: {e}")
    pol = Draft202012Validator(json.loads((schemas / "policy-v1.schema.json").read_text(encoding="utf-8")))
    dec = Draft202012Validator(json.loads((schemas / "decision-v1.schema.json").read_text(encoding="utf-8")))
    for f in sorted(ex.glob("*.yaml")):
        errs = sorted(pol.iter_errors(yaml.safe_load(f.read_text(encoding="utf-8"))), key=lambda e: list(e.path))
        if errs:
            failures += 1
            print(f"FAIL {f.name}: {errs[0].message[:160]} at {pointer(errs[0].path)}")
        else:
            ok += 1
            print(f"OK {f.name}")
    for f in sorted(ex.glob("decision-*.json")):
        errs = list(dec.iter_errors(json.loads(f.read_text(encoding="utf-8"))))
        if errs:
            failures += 1
            print(f"FAIL {f.name}: {errs[0].message[:160]}")
        else:
            ok += 1
            print(f"OK {f.name}")
    for f in sorted((ex / "rejected").glob("*.yaml")):
        text = f.read_text(encoding="utf-8")
        m = re.search(r"^# expect: (\S+) at (\S+)$", text, re.M)
        if not m:
            failures += 1
            print(f"FAIL {f.name}: no '# expect:' header")
            continue
        want = (m.group(1), m.group(2))
        errs = list(pol.iter_errors(yaml.safe_load(text)))
        found = set()
        stack = list(errs)
        while stack:  # include the branch errors of oneOf/anyOf, so that the precise reason can be named
            e = stack.pop()
            found.add((e.validator, pointer(e.absolute_path)))
            stack.extend(e.context or [])
        if want in found:
            rejected += 1
            print(f"REJECTED {f.name}: {want[0]} at {want[1]} (as expected)")
        else:
            failures += 1
            print(f"FAIL {f.name}: expected {want}, got {sorted(found) or 'valid'}")
    print(f"{ok} x OK, {rejected} x rejected, {failures} x failed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
