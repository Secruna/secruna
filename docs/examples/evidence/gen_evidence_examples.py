#!/usr/bin/env python3
"""Generates the Evidence schemas and a signed example manifest (evidence).

Run with the documentation virtual environment (pyyaml, jsonschema, cryptography):
    python gen_evidence_examples.py
Writes ../../schemas/{framework,evidence-manifest}-v1.schema.json, validates ncsc-agentic-ai-2026.1.yaml, builds
pack-example/ (results.json, manifest.dsse.json) with the TEST audit key of examples/audit, and runs the offline
verification steps of `secruna evidence verify`, including two tamper cases."""
import base64
import hashlib
import json
import re
import sys
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator

HERE = Path(__file__).resolve().parent
ARCH = HERE.parent.parent
sys.path.insert(0, str(ARCH / "examples" / "audit"))
sys.path.insert(0, str(ARCH / "examples" / "mcpid"))
import audit_ref  # noqa: E402  (DSSE helpers, checkpoint schema, test key)
import status_ref  # noqa: E402

B32 = "[0-9a-hjkmnp-tv-z]{26}"
SHA = {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"}
TS = {"type": "string", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3}Z$"}
QUERY = {"type": "string", "pattern": "^q\\.[a-z_]+\\.[a-z_]+/v[0-9]+$"}
STATUS = {"enum": ["evidenced", "partially_evidenced", "gap", "not_assessed", "attested", "not_applicable"]}
FORBIDDEN = ["compliant", "compliance achieved", "conforms", "conformant", "meets", "passes", "passed", "certified", "guaranteed"]

framework_schema = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://schemas.secruna.com/framework/v1.json",
    "title": "Secruna evidence framework mapping (secruna.framework/v1)",
    "type": "object", "additionalProperties": False,
    "required": ["schema", "key", "version", "status", "title", "publisher", "references", "licence_note",
                 "mapping_author", "changelog", "controls"],
    "properties": {
        "schema": {"const": "secruna.framework/v1"},
        "key": {"type": "string", "pattern": "^[a-z0-9][a-z0-9-]{1,62}$"},
        "version": {"type": "string", "pattern": "^[0-9]{4}\\.[0-9]+$", "description": "Mapping version: year and sequence."},
        "status": {"enum": ["draft", "released"]},
        "title": {"type": "string", "maxLength": 200},
        "publisher": {"type": "string", "maxLength": 200},
        "framework_edition": {"type": "string", "maxLength": 100, "description": "Edition of the source framework, e.g. ISO/IEC 42001:2023."},
        "references": {"type": "array", "minItems": 1, "items": {"type": "object", "additionalProperties": False,
                       "required": ["title", "url"], "properties": {"title": {"type": "string"}, "url": {"type": "string", "pattern": "^https://"}}}},
        "licence_note": {"type": "string", "minLength": 20, "maxLength": 1000},
        "mapping_author": {"type": "string"},
        "reviewer": {"type": "object", "additionalProperties": False, "required": ["name", "role", "reviewed_on"],
                     "properties": {"name": {"type": "string"}, "role": {"type": "string"},
                                    "reviewed_on": {"type": "string", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}$"}}},
        "changelog": {"type": "array", "minItems": 1, "items": {"type": "object", "additionalProperties": False,
                      "required": ["version", "date", "change"], "properties": {"version": {"type": "string"},
                      "date": {"type": "string", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}$"}, "change": {"type": "string"}}}},
        "controls": {"type": "array", "minItems": 1, "maxItems": 500, "items": {
            "type": "object", "additionalProperties": False, "required": ["id", "title", "summary", "requirements", "limits"],
            "properties": {
                "id": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"},
                "title": {"type": "string", "maxLength": 120, "description": "Short title in Secruna's own words."},
                "summary": {"type": "string", "maxLength": 600, "description": "Own-words summary; never the framework's text."},
                "reference": {"type": "string", "maxLength": 300},
                "requirements": {"type": "array", "maxItems": 12, "items": {
                    "type": "object", "additionalProperties": False, "required": ["query", "role"],
                    "properties": {
                        "query": QUERY,
                        "role": {"enum": ["supports", "contradicts"]},
                        "params": {"type": "object"},
                        "min_items": {"type": "integer", "minimum": 0, "default": 1},
                        "coverage_pct": {"type": "integer", "minimum": 0, "maximum": 100, "default": 0},
                    }}},
                "limits": {"type": "string", "minLength": 10, "maxLength": 600},
                "answer_template": {"type": "string", "maxLength": 1200},
            }}},
    },
    "allOf": [{"if": {"properties": {"status": {"const": "released"}}}, "then": {"required": ["reviewer"]}}],
}

manifest_schema = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://schemas.secruna.com/evidence-manifest/v1.json",
    "title": "Secruna evidence pack manifest (secruna.evidence-manifest/v1)",
    "type": "object", "additionalProperties": False,
    "required": ["schema", "pack_id", "org_id", "state", "framework", "mapping", "period", "scope", "as_of", "generated_at",
                 "prepared_by", "population", "coverage", "chain", "queries", "files", "generator", "keyset"],
    "properties": {
        "schema": {"const": "secruna.evidence-manifest/v1"},
        "pack_id": {"type": "string", "pattern": f"^evp_{B32}$"},
        "org_id": {"type": "string", "pattern": f"^org_{B32}$"},
        "state": {"enum": ["draft", "reviewed"]},
        "framework": {"type": "object", "additionalProperties": False, "required": ["key", "version", "sha256", "status"],
                      "properties": {"key": {"type": "string"}, "version": {"type": "string"}, "sha256": SHA,
                                     "status": {"enum": ["draft", "released"]}, "reviewer": {"type": "string"},
                                     "source": {"enum": ["vendor", "import", "custom"]}}},
        "mapping": {"type": "object", "additionalProperties": False, "required": ["review_stale"],
                    "description": "Review of the framework mapping this pack used (SEC-158). reviewed_on is absent while the mapping is a draft; review_stale is true when reviewed_on is more than 12 months before as_of, and for a draft.",
                    "properties": {"reviewed_on": {"type": "string", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}$"},
                                   "review_stale": {"type": "boolean"}}},
        "period": {"type": "object", "additionalProperties": False, "required": ["start", "end"], "properties": {"start": TS, "end": TS}},
        "scope": {"type": "object", "additionalProperties": False, "required": ["kind"],
                  "properties": {"kind": {"enum": ["organisation", "team"]}, "team_id": {"type": "string"}, "team_name": {"type": "string"}}},
        "as_of": {**TS, "description": "Time of the checkpoint that froze the inputs. Printed in the files; part of the reproducible content."},
        "generated_at": {**TS, "description": "Wall-clock time of generation. The only member that differs between two generations of the same inputs."},
        "prepared_by": {"type": "object", "required": ["id", "display_name"]},
        "reviewed_by": {"type": "object", "required": ["id", "display_name"]},
        "reviewed_at": TS,
        "population": {"type": "object", "additionalProperties": False, "required": ["seats", "developers_covered", "devices_covered", "devices_enrolled"],
                       "properties": {k: {"type": "integer", "minimum": 0} for k in ("seats", "developers_covered", "devices_covered", "devices_enrolled")}},
        "coverage": {"type": "object", "additionalProperties": False, "required": ["controls", "by_status"],
                     "properties": {"controls": {"type": "integer", "minimum": 0},
                                    "by_status": {"type": "object", "additionalProperties": False,
                                                  "required": STATUS["enum"], "properties": {s: {"type": "integer", "minimum": 0} for s in STATUS["enum"]}}}},
        "chain": {"type": "object", "additionalProperties": False, "required": ["head_seq", "head_hash", "checkpoint"],
                  "properties": {"head_seq": {"type": "integer", "minimum": 0}, "head_hash": SHA,
                                 "checkpoint": {"type": "object", "required": ["payloadType", "payload", "signatures"]}}},
        "queries": {"type": "array", "items": {"type": "object", "additionalProperties": False, "required": ["name", "count"],
                    "properties": {"name": QUERY,
                                   "count": {"type": "integer", "description": "Number of supporting items the query returned; the items that contradict the control are counted in contradicting, not here."},
                                   "contradicting": {"type": "integer", "description": "Number of contradicting items the query returned."}}}},
        "files": {"type": "array", "minItems": 1, "items": {"type": "object", "additionalProperties": False, "required": ["name", "sha256", "size_bytes"],
                  "properties": {"name": {"type": "string"}, "sha256": SHA, "size_bytes": {"type": "integer", "minimum": 0},
                                 "media_type": {"type": "string"}}}},
        "generator": {"type": "object", "additionalProperties": False, "required": ["secruna_control", "template_sha256"],
                      "properties": {"secruna_control": {"type": "string"}, "typst": {"type": "string"}, "template_sha256": SHA}},
        "keyset": {"type": "object"},
    },
    "allOf": [{"if": {"properties": {"state": {"const": "reviewed"}}}, "then": {"required": ["reviewed_by", "reviewed_at"]}}],
}


def forbidden_hits(text):
    return [w for w in FORBIDDEN if re.search(r"\b" + re.escape(w) + r"\b", text, re.I)]


def verify_pack(d, anchor=None, keyset=None):
    """Steps of `secruna evidence verify` (evidence, offline verification)."""
    env = json.loads((d / "manifest.dsse.json").read_text())
    ks = keyset or json.loads(base64.b64decode(env["payload"]))["keyset"]
    try:
        m = audit_ref.open_envelope(env, ks, "application/vnd.secruna.evidence-manifest.v1+json")
    except Exception as e:  # noqa: BLE001
        return "failed", "manifest_signature:" + type(e).__name__
    if list(Draft202012Validator(manifest_schema).iter_errors(m)):
        return "failed", "manifest_schema"
    for f in m["files"]:
        data = (d / f["name"]).read_bytes()
        if audit_ref.sha(data) != f["sha256"] or len(data) != f["size_bytes"]:
            return "failed", "file_hash_mismatch:" + f["name"]
    try:
        cp = audit_ref.open_envelope(m["chain"]["checkpoint"], ks, "application/vnd.secruna.checkpoint.v1+json")
    except Exception as e:  # noqa: BLE001
        return "failed", "checkpoint_signature:" + type(e).__name__
    if cp["org_id"] != m["org_id"] or cp["seq"] != m["chain"]["head_seq"] or cp["head_hash"] != m["chain"]["head_hash"]:
        return "failed", "checkpoint_mismatch"
    if anchor is None:
        return "ok", "anchor not supplied"
    try:
        a = audit_ref.open_envelope(anchor, ks, "application/vnd.secruna.checkpoint.v1+json")
    except Exception as e:  # noqa: BLE001
        return "failed", "anchor_signature:" + type(e).__name__
    if a["org_id"] != m["org_id"]:
        return "failed", "anchor_other_organisation"
    if a["seq"] != cp["seq"]:
        return "unverifiable", "anchor is for seq %d, the pack for seq %d" % (a["seq"], cp["seq"])
    return ("ok", "anchor matches") if a["head_hash"] == cp["head_hash"] else ("failed", "anchor_mismatch")


def main():
    sch = ARCH / "schemas"
    for name, s in (("framework", framework_schema), ("evidence-manifest", manifest_schema)):
        Draft202012Validator.check_schema(s)
        (sch / f"{name}-v1.schema.json").write_text(json.dumps(s, indent=2) + "\n", encoding="utf-8")
    fw_text = (HERE / "ncsc-agentic-ai-2026.1.yaml").read_text(encoding="utf-8")
    fw = yaml.safe_load(fw_text)
    errs = list(Draft202012Validator(framework_schema).iter_errors(fw))
    assert not errs, errs[0].message
    body = json.dumps({k: v for k, v in fw.items() if k != "changelog"})
    assert not forbidden_hits(body), forbidden_hits(body)
    # results for the example: an organisation with NO events -> every control not_assessed (PRD §14.4 criterion 1)
    results = []
    for c in fw["controls"]:
        ctl = status_ref.Control(c["id"], [status_ref.Requirement(r["query"], r["role"], r.get("min_items", 1), r.get("coverage_pct", 0))
                                           for r in c["requirements"]])
        out = status_ref.compute(ctl, {})
        results.append({"control_id": c["id"], **out, "requirements": [{"query": r["query"], "role": r["role"], "count": 0,
                        "contradicting": 0, "example_ids": []} for r in c["requirements"]]})
    assert all(r["status"] == "not_assessed" for r in results)
    out = HERE / "pack-example"
    out.mkdir(exist_ok=True)
    rj = (json.dumps({"schema": "secruna.evidence-results/v1", "results": results}, indent=1) + "\n").encode()
    (out / "results.json").write_bytes(rj)
    org = audit_ref.ORG_ID
    cp = {"schema": "secruna.checkpoint/v1", "org_id": org, "seq": 1, "head_hash": "sha256:" + "5b" * 32, "first_seq": 1,
          "record_count": 1, "created_at": "2026-11-22T16:00:00.000Z", "previous_checkpoint_hash": audit_ref.GENESIS, "reason": "evidence"}
    keyset = json.loads((ARCH / "examples" / "audit" / "test-keyset.json").read_text())
    by = {s: 0 for s in STATUS["enum"]}
    for r in results:
        by[r["status"]] += 1
    queries = sorted({r["query"] for c in fw["controls"] for r in c["requirements"]})
    manifest = {
        "schema": "secruna.evidence-manifest/v1", "pack_id": "evp_01jd4c00000000000000000001", "org_id": org, "state": "draft",
        "framework": {"key": fw["key"], "version": fw["version"], "sha256": audit_ref.sha(fw_text.encode()), "status": fw["status"], "source": "vendor"},
        "mapping": ({"reviewed_on": fw["reviewer"]["reviewed_on"], "review_stale": False} if fw.get("reviewer") else {"review_stale": True}),
        "period": {"start": "2026-08-01T00:00:00.000Z", "end": "2026-11-01T00:00:00.000Z"}, "scope": {"kind": "organisation"},
        "as_of": cp["created_at"], "generated_at": "2026-11-22T16:00:41.300Z",
        "prepared_by": {"id": "usr_01jcz9a3b5c7d9e1f3g5h7j9k1", "display_name": "Example Admin"},
        "population": {"seats": 30, "developers_covered": 0, "devices_covered": 0, "devices_enrolled": 0},
        "coverage": {"controls": len(results), "by_status": by},
        "chain": {"head_seq": 1, "head_hash": cp["head_hash"], "checkpoint": audit_ref.sign("application/vnd.secruna.checkpoint.v1+json", cp)},
        "queries": [{"name": q, "count": 0, "contradicting": 0} for q in queries],
        "files": [{"name": "results.json", "sha256": audit_ref.sha(rj), "size_bytes": len(rj), "media_type": "application/json"}],
        "generator": {"secruna_control": "0.0.0-design", "template_sha256": "sha256:" + "00" * 32},
        "keyset": keyset,
    }
    errs = list(Draft202012Validator(manifest_schema).iter_errors(manifest))
    assert not errs, errs[0].message
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
    (out / "manifest.dsse.json").write_text(json.dumps(audit_ref.sign("application/vnd.secruna.evidence-manifest.v1+json", manifest), indent=1) + "\n")
    anchor = audit_ref.sign("application/vnd.secruna.checkpoint.v1+json", cp)
    r1 = verify_pack(out, anchor, keyset)
    import shutil, tempfile
    tmp = Path(tempfile.mkdtemp(dir=str(HERE)))
    try:
        shutil.copytree(out, tmp / "t")
        b = bytearray((tmp / "t" / "results.json").read_bytes()); b[60] ^= 1
        (tmp / "t" / "results.json").write_bytes(bytes(b))
        r2 = verify_pack(tmp / "t", anchor, keyset)
    finally:
        shutil.rmtree(tmp)
    other = dict(cp, head_hash="sha256:" + "77" * 32)
    r3 = verify_pack(out, audit_ref.sign("application/vnd.secruna.checkpoint.v1+json", other), keyset)
    assert r1 == ("ok", "anchor matches") and r2[0] == "failed" and r3 == ("failed", "anchor_mismatch"), (r1, r2, r3)
    print("schemas valid; framework example valid (%d controls, %d distinct queries); forbidden words: none" % (len(fw["controls"]), len(queries)))
    print("empty organisation: every control", sorted(set(r["status"] for r in results)))
    print("pack verify:", r1, "| one byte of a file changed:", r2, "| anchor with another head:", r3)


if __name__ == "__main__":
    main()
