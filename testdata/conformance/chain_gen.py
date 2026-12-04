#!/usr/bin/env python3
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
"""Writes chain.jsonl from the reference implementation of the audit chain.

Every vector's "reference" result is what verify_records of
docs/examples/audit/audit_ref.py returns for its lines, and nothing else computes it.
The lines are the committed example export (examples/audit/export/audit-2026-11.jsonl), changed
by the mutations that audit_ref.py's main() applies (copied below with the name of their check), plus
cases that the reference does not hold (marked "check": null). pkg/chain/conformance_test.go maps
each reference result to the result of pkg/chain.

audit_ref.py imports cryptography and jsonschema at the top, for its signing and schema parts; those
are replaced by empty stubs here, because verify_records, record_hash and append use neither.
Standard library only. Run from anywhere:

    python3 testdata/conformance/chain_gen.py          # rewrite chain.jsonl
    python3 testdata/conformance/chain_gen.py --check  # exit 1 when it would change
"""
import copy
import json
import sys
import types
from pathlib import Path

sys.dont_write_bytecode = True  # leave no __pycache__ beside the reference implementation

HERE = Path(__file__).resolve().parent
AUDIT = HERE.parents[1] / "docs" / "examples" / "audit"

for name in ("cryptography", "cryptography.hazmat", "cryptography.hazmat.primitives",
             "cryptography.hazmat.primitives.asymmetric", "cryptography.hazmat.primitives.asymmetric.ed25519",
             "jsonschema"):
    sys.modules[name] = types.ModuleType(name)
sys.modules["cryptography.hazmat.primitives"].serialization = None
sys.modules["cryptography.hazmat.primitives.asymmetric.ed25519"].Ed25519PrivateKey = None
sys.modules["cryptography.hazmat.primitives.asymmetric.ed25519"].Ed25519PublicKey = None
sys.modules["jsonschema"].Draft202012Validator = None
sys.path.insert(0, str(AUDIT))
import audit_ref as ref  # noqa: E402

GENESIS = ref.GENESIS
OUT = []


def add(vid, name, check, lines, from_seq=0, from_hash=GENESIS):
    """check is the name of the check() call of audit_ref.py whose chain part this is, or None."""
    status, detail = ref.verify_records(lines, from_hash, from_seq + 1)
    OUT.append({"id": vid, "origin": "new", "name": name, "check": check, "spec": "audit",
                "from": {"seq": from_seq, "hash": from_hash}, "lines": lines,
                "reference": dict(detail, status=status)})


def rebase(records, from_seq, from_hash):
    """Renumbers records from from_seq + 1 and rechains them after from_hash, with ref.record_hash."""
    out, prev = [], from_hash
    for i, r in enumerate(records, from_seq + 1):
        r = dict(r, seq=i, prev_hash=prev)
        r["hash"] = ref.record_hash(r)
        out.append(json.dumps(r, separators=(",", ":"), ensure_ascii=False))
        prev = r["hash"]
    return out


def main():
    lines = (AUDIT / "export" / "audit-2026-11.jsonl").read_text(encoding="utf-8").splitlines()
    recs = [json.loads(x) for x in lines]

    add("AUD-01", "intact export, chain part", "intact export, with anchor and independent key set", lines)
    mod = json.loads(lines[3]); mod["type"] = "approval.denied"
    add("AUD-03", "record 4 modified (type changed)", "record 4 modified (type changed)",
        lines[:3] + [json.dumps(mod)] + lines[4:])
    mod = json.loads(lines[1]); mod["payload"]["bundle_version"] = 13
    add("AUD-04", "record 2 payload changed", "record 2 payload changed", [lines[0], json.dumps(mod)] + lines[2:])
    add("AUD-05", "record 3 removed", "record 3 removed", lines[:2] + lines[3:])
    add("AUD-06", "records 4 and 5 swapped", "records 4 and 5 swapped", lines[:3] + [lines[4], lines[3]] + lines[5:])
    renum = [json.loads(x) for x in lines[:2] + lines[3:]]
    for i, r in enumerate(renum, 1):
        r["seq"] = i
    add("AUD-07", "record 3 removed and the rest renumbered", "record 3 removed and the rest renumbered",
        [json.dumps(r) for r in renum])
    er = json.loads(lines[5]); del er["payload"]
    add("AUD-08", "record 6 payload erased: chain verifies, erasure reported",
        "record 6 payload erased (FR-5.16): chain still verifies, erasure reported", lines[:5] + [json.dumps(er)])
    add("AUD-09", "last line removed, chain part (the export verifier fails it on the manifest)",
        "last line removed from the exported file (PRD §12.3 criterion 5)", lines[:5])
    forged = []
    for r in recs:
        p = copy.deepcopy(r["payload"])
        if r["seq"] == 2:
            p["change_comment"] = "(rewritten)"
        ref.append(forged, r["ts"], r["id"], r["type"], r["actor"], p, r.get("subject"))
    add("AUD-13", "history rewritten consistently, chain part (only an anchor reveals it)",
        "history rewritten and re-signed with the real key: passes without an anchor",
        [json.dumps(r, separators=(",", ":")) for r in forged])

    add("AUD-20", "record 3 repeated", None, lines[:3] + [lines[2]] + lines[3:])
    add("AUD-21", "record 4 is not JSON", None, lines[:3] + [lines[3][:-1]] + lines[4:])
    mod = json.loads(lines[3]); mod[""] = "added"
    add("AUD-22", "record 4 gains a member with the empty name", None, lines[:3] + [json.dumps(mod)] + lines[4:])
    two = [json.loads(x) for x in lines]
    del two[1]["payload"], two[3]["payload"]
    add("AUD-23", "payloads of records 2 and 4 erased", None, [json.dumps(r) for r in two])
    tomb = recs[-1]["hash"]
    add("AUD-30", "verification from a tombstone at seq 1000", None, rebase(recs[:3], 1000, tomb), 1000, tomb)
    add("AUD-31", "the same records against a tombstone with another hash", None,
        rebase(recs[:3], 1000, tomb), 1000, GENESIS[:-1] + "1")
    add("AUD-32", "the same records against a tombstone at seq 999", None, rebase(recs[:3], 1000, tomb), 999, tomb)

    head = {"provenance": {
        "origin": "conventions.md 4.1; written by chain_gen.py: reference results of verify_records of "
                  "docs/examples/audit/audit_ref.py (ADR 0005 verification) on its example export",
        "date": "2026-11-23", "reviewed_for_client_names": True, "reviewed_for_confidential_content": True}}
    text = "".join(json.dumps(v, ensure_ascii=False) + "\n" for v in [head] + OUT)
    target = HERE / "chain.jsonl"
    if "--check" in sys.argv[1:]:
        return 0 if target.read_text(encoding="utf-8") == text else 1
    target.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
