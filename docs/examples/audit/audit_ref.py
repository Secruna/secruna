#!/usr/bin/env python3
"""Reference implementation of the Control audit chain, checkpoint, export and offline verification
(control-plane, audit log; conventions §4.1 and §5).

Run with the documentation virtual environment (jsonschema, cryptography):
    python audit_ref.py
Writes ../../schemas/{audit,checkpoint,audit-export,deletion-statement}-v1.schema.json and, beside this script, an
example export (audit-2026-11.jsonl, manifest.dsse.json, anchor.json, test-keyset.json) and a signed deletion
statement (deletion-statement.dsse.json), then verifies them and proves that a modified, removed, reordered or
truncated record, a changed payload, a changed file and a changed anchor are each detected, that an erased payload
is reported as erased, not as tampering (NFR-4.6, FR-4.8, FR-5.7), and that an export verified only against the key
set it carries itself is reported as "self-consistent; signer not verified" and does not pass (SEC-98, SG-37).
Every record carries `source` (server or device; ADR 0025, SEC-99).
The signing key is a TEST key derived from a public seed. It must never be trusted by any build."""
import base64
import copy
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from jsonschema import Draft202012Validator

HERE = Path(__file__).resolve().parent
ARCH = HERE.parent.parent
sys.path.insert(0, str(ARCH / "examples" / "mcpid"))
import mcpid_ref  # noqa: E402  RFC 8785 canonicalisation shared by the reference scripts

jcs = lambda o: mcpid_ref.jcs(o).encode("utf-8")
sha = lambda b: "sha256:" + hashlib.sha256(b).hexdigest()
GENESIS = "sha256:" + "0" * 64
B32 = "[0-9a-hjkmnp-tv-z]{26}"
SHA = {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"}
TS = {"type": "string", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3}Z$"}
ORG = {"type": "string", "pattern": f"^org_{B32}$"}
DSSE = {"type": "object", "required": ["payloadType", "payload", "signatures"]}

audit_schema = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://schemas.secruna.com/audit/v1.json",
    "title": "Secruna audit record (secruna.audit/v1)",
    "description": "hash = sha256(JCS(record without the members hash and payload)). payload is detached: the hash "
                   "covers payload_sha256 = sha256(JCS(payload)). Readers ignore unknown members.",
    "type": "object",
    "required": ["schema", "org_id", "seq", "ts", "id", "type", "source", "actor", "payload_sha256", "prev_hash", "hash"],
    "properties": {
        "schema": {"const": "secruna.audit/v1"},
        "org_id": ORG,
        "seq": {"type": "integer", "minimum": 1},
        "ts": TS,
        "id": {"type": "string", "pattern": f"^(aud|evt)_{B32}$"},
        "type": {"type": "string", "pattern": "^[a-z_]+(\\.[a-z_]+)+$"},
        "source": {"enum": ["server", "device"],
                   "description": "ADR 0025: server = observed by Control (approvals, publishes, sign-ins, gateway calls, "
                                  "enrolment, system and platform records); device = reported by a device about itself "
                                  "(every guard.* type). Covered by the hash."},
        "actor": {"type": "object", "required": ["type"], "properties": {
            "type": {"enum": ["user", "device", "api_token", "gateway_key", "system", "platform"]},
            "id": {"type": "string"}, "user_id": {"type": "string"},
            "channel": {"enum": ["web", "slack", "teams", "api", "cli"]}}},
        "subject": {"type": "object", "required": ["type", "id"],
                    "properties": {"type": {"type": "string"}, "id": {"type": "string"}}},
        "payload_sha256": SHA,
        "payload": {"type": "object", "description": "Absent after erasure (FR-5.16)."},
        "prev_hash": SHA,
        "hash": SHA,
    },
}
checkpoint_schema = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://schemas.secruna.com/checkpoint/v1.json",
    "title": "Secruna audit checkpoint (secruna.checkpoint/v1)",
    "type": "object", "additionalProperties": False,
    "required": ["schema", "org_id", "seq", "head_hash", "first_seq", "record_count", "created_at",
                 "previous_checkpoint_hash", "reason"],
    "properties": {
        "schema": {"const": "secruna.checkpoint/v1"}, "org_id": ORG,
        "seq": {"type": "integer", "minimum": 0}, "head_hash": SHA,
        "first_seq": {"type": "integer", "minimum": 1, "description": "First retained seq at the time of the checkpoint."},
        "record_count": {"type": "integer", "minimum": 0, "description": "Records appended since genesis; equals seq."},
        "created_at": TS,
        "previous_checkpoint_hash": {**SHA, "description": "sha256 of the previous checkpoint's JCS payload; genesis value for the first."},
        "reason": {"enum": ["hourly", "daily", "export", "evidence", "manual", "deletion"]},
    },
}
export_schema = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://schemas.secruna.com/audit-export/v1.json",
    "title": "Secruna audit export manifest (secruna.audit-export/v1)",
    "type": "object", "additionalProperties": False,
    "required": ["schema", "org_id", "export_id", "created_at", "range", "first_prev_hash", "last_hash",
                 "record_count", "files", "checkpoint", "keyset"],
    "properties": {
        "schema": {"const": "secruna.audit-export/v1"}, "org_id": ORG,
        "export_id": {"type": "string", "pattern": f"^exp_{B32}$"},
        "created_at": TS,
        "range": {"type": "object", "additionalProperties": False, "required": ["from_seq", "to_seq", "from_ts", "to_ts"],
                  "properties": {"from_seq": {"type": "integer", "minimum": 1}, "to_seq": {"type": "integer", "minimum": 1},
                                 "from_ts": TS, "to_ts": TS}},
        "filter": {"type": "object", "description": "Present when the export is not the complete range (types). "
                   "A filtered export cannot be chain-verified and says so.", "properties": {"types": {"type": "array", "items": {"type": "string"}}}},
        "first_prev_hash": SHA, "last_hash": SHA,
        "record_count": {"type": "integer", "minimum": 0},
        "erased_payloads": {"type": "integer", "minimum": 0},
        "files": {"type": "array", "minItems": 1, "items": {"type": "object", "additionalProperties": False,
                  "required": ["name", "sha256", "size_bytes"], "properties": {
                      "name": {"type": "string"}, "sha256": SHA, "size_bytes": {"type": "integer", "minimum": 0},
                      "records": {"type": "integer", "minimum": 0}}}},
        "tombstones": {"type": "array", "items": {"type": "object", "required": ["segment_month", "first_seq", "last_seq", "last_hash"]}},
        "checkpoint": {**DSSE, "description": "Checkpoint taken for this export; its seq is >= range.to_seq."},
        "keyset": {"type": "object", "description": "secruna.keyset/v1 with the audit keys valid at created_at. A "
                   "verifier does not trust it by itself (SEC-98): it compares keyset_sha256 with a key set the user "
                   "supplied or fetched."},
        "keyset_sha256": {**SHA, "description": "sha256 of the JCS of keyset; printed by the verifier and on the "
                          "organisation's settings page (SEC-98)."},
        "source_counts": {"type": "object", "additionalProperties": False, "required": ["server", "device"],
                          "properties": {"server": {"type": "integer", "minimum": 0}, "device": {"type": "integer", "minimum": 0}},
                          "description": "Records per source in the range (SEC-99)."},
    },
}
deletion_schema = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://schemas.secruna.com/deletion-statement/v1.json",
    "title": "Secruna organisation deletion statement (secruna.deletion-statement/v1)",
    "description": "Payload of a DSSE envelope (payload type application/vnd.secruna.deletion-statement.v1+json) signed "
                   "with the deployment audit key and e-mailed to the Owners when job org.delete completes (FR-4.12, "
                   "W5-56). States the three parts of a deletion separately: live data (deleted), backups (expire by "
                   "a date) and anchors (hashes only, expire with their Object Lock retention).",
    "type": "object", "additionalProperties": False,
    "required": ["schema", "org_id", "org_name_sha256", "requested_at", "scheduled_for", "completed_at", "final_checkpoint",
                 "live_data", "backups", "anchors", "deployment"],
    "properties": {
        "schema": {"const": "secruna.deletion-statement/v1"}, "org_id": ORG,
        "org_name_sha256": {**SHA, "description": "sha256 of the organisation name as it was; the name itself is not kept."},
        "requested_at": TS, "scheduled_for": TS, "completed_at": TS,
        "final_checkpoint": {"type": "object", "additionalProperties": False, "required": ["seq", "head_hash", "envelope_sha256"],
                             "properties": {"seq": {"type": "integer", "minimum": 0}, "head_hash": SHA, "envelope_sha256": SHA},
                             "description": "The checkpoint with reason deletion taken before the first row was deleted."},
        "live_data": {"type": "object", "additionalProperties": False,
                      "required": ["deleted_at", "tables", "rows_deleted", "objects_deleted", "secrets_deleted", "identities_erased",
                                   "signing_keys_scheduled_for_deletion"],
                      "properties": {"deleted_at": TS,
                                     "tables": {"type": "integer", "minimum": 0, "description": "Tenant tables checked empty for org_id."},
                                     "rows_deleted": {"type": "integer", "minimum": 0},
                                     "objects_deleted": {"type": "integer", "minimum": 0},
                                     "secrets_deleted": {"type": "integer", "minimum": 0},
                                     "identities_erased": {"type": "integer", "minimum": 0},
                                     "identities_retained_in_use": {"type": "integer", "minimum": 0,
                                                                    "description": "Identities still used by an account in another organisation."},
                                     "signing_keys_scheduled_for_deletion": {"type": "array", "items": {"type": "string"}}}},
        "backups": {"type": "object", "additionalProperties": False, "required": ["retention_days", "expire_by", "statement"],
                    "properties": {"retention_days": {"type": "integer", "minimum": 0, "maximum": 35}, "expire_by": TS,
                                   "statement": {"type": "string", "description": "Fixed text: backups are not edited; they expire by expire_by and are restored only for disaster recovery, after which org.delete runs again."}}},
        "anchors": {"type": "object", "additionalProperties": False, "required": ["count", "content", "expire_by"],
                    "properties": {"count": {"type": "integer", "minimum": 0},
                                   "content": {"const": "checkpoint envelopes: organisation id, sequence numbers and hashes; no personal data"},
                                   "expire_by": TS}},
        "deployment": {"enum": ["hosted", "self_hosted"]},
    },
}

ORG_ID = "org_01jcz8p4m2n6q8r0s2t4v6w8x0"
KID = "secruna-audit-TEST"


def key():
    k = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"secruna-audit-TEST-ONLY-key-do-not-trust").digest())
    return k, k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def pae(t, body):
    t = t.encode()
    return b"DSSEv1 " + str(len(t)).encode() + b" " + t + b" " + str(len(body)).encode() + b" " + body


def sign(ptype, doc):
    body = jcs(doc)
    return {"payloadType": ptype, "payload": base64.b64encode(body).decode(),
            "signatures": [{"keyid": KID, "sig": base64.b64encode(key()[0].sign(pae(ptype, body))).decode()}]}


def open_envelope(env, keyset, ptype):
    if env["payloadType"] != ptype:
        raise ValueError("payload type")
    body = base64.b64decode(env["payload"])
    for s in env["signatures"]:
        for k in keyset["keys"]:
            if k["kid"] == s["keyid"] and k["purpose"] == "audit" and not k.get("revoked_at"):
                Ed25519PublicKey.from_public_bytes(base64.b64decode(k["public_key"])).verify(
                    base64.b64decode(s["sig"]), pae(ptype, body))
                return json.loads(body)
    raise ValueError("no acceptable signature")


def record_hash(rec):
    return sha(jcs({k: v for k, v in rec.items() if k not in ("hash", "payload")}))


def append(chain, ts, rid, rtype, actor, payload, subject=None):
    """Append algorithm of control-plane (audit log, append): seq = head + 1, prev_hash = head hash."""
    prev = chain[-1]["hash"] if chain else GENESIS
    rec = {"schema": "secruna.audit/v1", "org_id": ORG_ID, "seq": len(chain) + 1, "ts": ts, "id": rid, "type": rtype,
           "source": "device" if rtype.startswith("guard.") else "server", "actor": actor}
    if subject:
        rec["subject"] = subject
    rec["payload_sha256"] = sha(jcs(payload))
    rec["prev_hash"] = prev
    rec["hash"] = record_hash(rec)
    rec["payload"] = payload
    chain.append(rec)
    return rec


def verify_records(lines, first_prev_hash=None, first_seq=None):
    """Offline chain verification. Returns (status, detail). status: ok | failed."""
    prev, expect, erased, n = first_prev_hash, first_seq, 0, 0
    last = None
    for i, line in enumerate(lines, 1):
        try:
            r = json.loads(line)
        except ValueError:
            return "failed", {"line": i, "reason": "not_json"}
        if expect is not None and r.get("seq") != expect:
            return "failed", {"line": i, "seq": r.get("seq"), "reason": "seq_gap_or_reorder", "expected_seq": expect}
        if prev is not None and r.get("prev_hash") != prev:
            return "failed", {"line": i, "seq": r.get("seq"), "reason": "prev_hash_mismatch"}
        if record_hash(r) != r.get("hash"):
            return "failed", {"line": i, "seq": r.get("seq"), "reason": "hash_mismatch"}
        if "payload" in r:
            if sha(jcs(r["payload"])) != r["payload_sha256"]:
                return "failed", {"line": i, "seq": r.get("seq"), "reason": "payload_mismatch"}
        else:
            erased += 1
        prev, expect, last, n = r["hash"], r["seq"] + 1, r, n + 1
    return "ok", {"records": n, "erased_payloads": erased, "last_seq": last["seq"] if last else None,
                  "last_hash": last["hash"] if last else None}


def verify_export(directory, anchor=None, keyset=None, trust_embedded=False):
    """`secruna audit verify DIR [--anchor FILE] [--keyset FILE | --fetch-keyset] [--trust-embedded-keys]` — the steps
    of control-plane §11.5. Without an independent key set the result is at best "self_consistent" (exit 1, SEC-98)."""
    d = Path(directory)
    env = json.loads((d / "manifest.dsse.json").read_text())
    embedded = json.loads(base64.b64decode(env["payload"]))["keyset"]
    ks = keyset or embedded                      # an independent key set, when supplied, is the trust root
    try:
        m = open_envelope(env, ks, "application/vnd.secruna.audit-export.v1+json")
    except Exception as e:  # noqa: BLE001
        return "failed", {"reason": "manifest_signature", "detail": type(e).__name__}
    errs = list(Draft202012Validator(export_schema).iter_errors(m))
    if errs:
        return "failed", {"reason": "manifest_schema", "detail": errs[0].message}
    for f in m["files"]:
        data = (d / f["name"]).read_bytes()
        if sha(data) != f["sha256"] or len(data) != f["size_bytes"]:
            return "failed", {"reason": "file_hash_mismatch", "file": f["name"]}
    jsonl = [f for f in m["files"] if f["name"].endswith(".jsonl")][0]
    lines = (d / jsonl["name"]).read_text().splitlines()
    st, det = verify_records(lines, m["first_prev_hash"], m["range"]["from_seq"])
    if st != "ok":
        return st, det
    if det["records"] != m["record_count"] or det["last_seq"] != m["range"]["to_seq"] or det["last_hash"] != m["last_hash"]:
        return "failed", {"reason": "truncated_or_extended", "records": det["records"], "expected": m["record_count"]}
    try:
        cp = open_envelope(m["checkpoint"], ks, "application/vnd.secruna.checkpoint.v1+json")
    except Exception as e:  # noqa: BLE001
        return "failed", {"reason": "checkpoint_signature", "detail": type(e).__name__}
    if cp["org_id"] != m["org_id"] or cp["seq"] < m["range"]["to_seq"]:
        return "failed", {"reason": "checkpoint_does_not_cover_export"}
    if cp["seq"] == m["range"]["to_seq"] and cp["head_hash"] != m["last_hash"]:
        return "failed", {"reason": "checkpoint_head_mismatch"}
    out = dict(det, checkpoint_seq=cp["seq"], anchor="not supplied")
    if anchor is not None:
        try:
            acp = open_envelope(anchor, ks, "application/vnd.secruna.checkpoint.v1+json")
        except Exception as e:  # noqa: BLE001
            return "failed", {"reason": "anchor_signature", "detail": type(e).__name__}
        if acp["org_id"] != m["org_id"]:
            return "failed", {"reason": "anchor_other_organisation"}
        if m["range"]["from_seq"] <= acp["seq"] <= m["range"]["to_seq"]:
            rec = json.loads(lines[acp["seq"] - m["range"]["from_seq"]])
            if rec["hash"] != acp["head_hash"]:
                return "failed", {"reason": "anchor_mismatch", "seq": acp["seq"]}
            out["anchor"] = f"matches the head recorded at seq {acp['seq']}"
        elif acp["seq"] == m["range"]["from_seq"] - 1:
            if acp["head_hash"] != m["first_prev_hash"]:
                return "failed", {"reason": "anchor_mismatch", "seq": acp["seq"]}
            out["anchor"] = f"matches the record before the export (seq {acp['seq']})"
        else:
            out["anchor"] = "outside the exported range (not comparable)"
    out["keyset_sha256"] = m.get("keyset_sha256")
    if keyset is None and not trust_embedded:
        return "self_consistent", dict(out, signer="not verified: only the key set embedded in the export was used")
    return "ok", out


def main():
    sch = ARCH / "schemas"
    for name, s in (("audit", audit_schema), ("checkpoint", checkpoint_schema), ("audit-export", export_schema),
                    ("deletion-statement", deletion_schema)):
        Draft202012Validator.check_schema(s)
        (sch / f"{name}-v1.schema.json").write_text(json.dumps(s, indent=2) + "\n", encoding="utf-8")
    usr, usr2, dev = "usr_01jcz9a3b5c7d9e1f3g5h7j9k1", "usr_01jcz9a3b5c7d9e1f3g5h7j9k2", "dev_01jd3m9x7k2q4w8e6r5t1y0v9z"
    apr = "apr_01jd4a9d7f0j3m6p9s2v5y8b1e"
    chain = []
    append(chain, "2026-11-22T09:00:00.000Z", "aud_01jd3s00000000000000000001", "org.created", {"type": "user", "id": usr, "channel": "web"},
           {"name": "acme", "slug": "acme"}, {"type": "organisation", "id": ORG_ID})
    append(chain, "2026-11-22T09:30:00.412Z", "aud_01jd3t5k7m9p1r3t5v7x9z1b3e", "policy.published", {"type": "user", "id": usr, "channel": "web"},
           {"bundle_version": 12, "payload_sha256": "sha256:" + "ab" * 32, "change_comment": "Route pushes to protected branches to the leads group.",
            "documents": ["pv_01jd3s0a0a0a0a0a0a0a0a0a0c"], "rollout": [{"teams": "all", "mode": "enforce"}]},
           {"type": "bundle", "id": "bnd_01jd3t5k7m9p1r3t5v7x9z1b3d"})
    append(chain, "2026-11-22T14:31:05.000Z", "aud_01jd4a9c00000000000000000a", "device.enrolled", {"type": "user", "id": usr2, "channel": "web"},
           {"device_id": dev, "host_name": "mbp-14", "os": "darwin", "key_fingerprint": "sha256:" + "cd" * 32}, {"type": "device", "id": dev})
    append(chain, "2026-11-22T14:31:05.902Z", "aud_01jd4a9d7f0j3m6p9s2v5y8b1f", "approval.requested", {"type": "device", "id": dev, "user_id": usr2},
           {"display_id": "r_9QX4KM", "group": "payments-leads", "rule_id": "team:payments/push-to-main-needs-lead",
            "action_fingerprint": "sha256:" + "3e" * 32, "kind": "shell", "class": "publish", "two_person": False,
            "expires_at": "2026-11-22T15:01:05.902Z", "context_level": "redacted"}, {"type": "approval_request", "id": apr})
    append(chain, "2026-11-22T14:31:40.118Z", "aud_01jd4aa000000000000000000b", "approval.approved", {"type": "user", "id": usr, "channel": "slack"},
           {"display_id": "r_9QX4KM", "votes": [{"approver_id": usr, "channel": "slack"}], "time_to_decision_ms": 34216,
            "grant_expires_at": "2026-11-22T14:46:40.118Z"}, {"type": "approval_request", "id": apr})
    append(chain, "2026-11-22T14:31:44.007Z", "evt_01jd4aa1b4d7g0j3m6p9s2v5y8", "guard.decision", {"type": "device", "id": dev, "user_id": usr2},
           {"received_at": "2026-11-22T14:31:44.007Z", "event": {"schema": "secruna.event/v1", "seq": 48204, "ts": "2026-11-22T14:31:42.650Z",
            "type": "guard.decision", "client": "claude-code", "kind": "shell", "summary": "git push origin main", "decision": "ask",
            "enforced": True, "route": "approvers:payments-leads", "rule_id": "team:payments/push-to-main-needs-lead",
            "resolution": "approved_by_approver", "hash": "sha256:" + "9a" * 32}}, {"type": "device", "id": dev})
    for r in chain:
        errs = list(Draft202012Validator(audit_schema).iter_errors(r))
        assert not errs, errs[0].message
    _, pub = key()
    keyset = {"schema": "secruna.keyset/v1", "issued_at": "2026-11-01T00:00:00.000Z",
              "note": "TEST key derived from a public seed for documentation examples only.",
              "keys": [{"kid": KID, "alg": "ed25519", "purpose": "audit", "public_key": base64.b64encode(pub).decode(),
                        "not_before": "2026-11-01T00:00:00.000Z", "not_after": "2027-11-01T00:00:00.000Z"}]}
    ks_schema = json.loads((sch / "keyset-v1.schema.json").read_text())
    assert not list(Draft202012Validator(ks_schema).iter_errors(keyset))
    cp_daily = {"schema": "secruna.checkpoint/v1", "org_id": ORG_ID, "seq": 3, "head_hash": chain[2]["hash"], "first_seq": 1,
                "record_count": 3, "created_at": "2026-11-22T14:31:05.100Z", "previous_checkpoint_hash": GENESIS, "reason": "daily"}
    cp_export = {"schema": "secruna.checkpoint/v1", "org_id": ORG_ID, "seq": 6, "head_hash": chain[5]["hash"], "first_seq": 1,
                 "record_count": 6, "created_at": "2026-11-22T15:00:00.000Z", "previous_checkpoint_hash": sha(jcs(cp_daily)), "reason": "export"}
    for c in (cp_daily, cp_export):
        assert not list(Draft202012Validator(checkpoint_schema).iter_errors(c))
    anchor = sign("application/vnd.secruna.checkpoint.v1+json", cp_daily)
    jsonl = "".join(json.dumps(r, separators=(",", ":"), ensure_ascii=False) + "\n" for r in chain).encode()
    cols = ["seq", "ts", "id", "type", "actor_type", "actor_id", "subject_type", "subject_id", "prev_hash", "hash"]
    csv = (",".join(cols) + "\n" + "".join(",".join(str(x) for x in (
        r["seq"], r["ts"], r["id"], r["type"], r["actor"]["type"], r["actor"].get("id", ""), r.get("subject", {}).get("type", ""),
        r.get("subject", {}).get("id", ""), r["prev_hash"], r["hash"])) + "\n" for r in chain)).encode()
    manifest = {"schema": "secruna.audit-export/v1", "org_id": ORG_ID, "export_id": "exp_01jd4b00000000000000000001",
                "keyset_sha256": sha(jcs(keyset)),
                "source_counts": {"server": sum(r["source"] == "server" for r in chain), "device": sum(r["source"] == "device" for r in chain)},
                "created_at": "2026-11-22T15:00:00.200Z",
                "range": {"from_seq": 1, "to_seq": 6, "from_ts": chain[0]["ts"], "to_ts": chain[-1]["ts"]},
                "first_prev_hash": GENESIS, "last_hash": chain[-1]["hash"], "record_count": 6, "erased_payloads": 0,
                "files": [{"name": "audit-2026-11.jsonl", "sha256": sha(jsonl), "size_bytes": len(jsonl), "records": 6},
                          {"name": "audit-2026-11.csv", "sha256": sha(csv), "size_bytes": len(csv), "records": 6}],
                "tombstones": [], "checkpoint": sign("application/vnd.secruna.checkpoint.v1+json", cp_export), "keyset": keyset}
    assert not list(Draft202012Validator(export_schema).iter_errors(manifest))
    out = HERE / "export"
    out.mkdir(exist_ok=True)
    (out / "audit-2026-11.jsonl").write_bytes(jsonl)
    (out / "audit-2026-11.csv").write_bytes(csv)
    (out / "manifest.dsse.json").write_text(json.dumps(sign("application/vnd.secruna.audit-export.v1+json", manifest), indent=2) + "\n")
    (HERE / "anchor.json").write_text(json.dumps(anchor, indent=2) + "\n")
    (HERE / "test-keyset.json").write_text(json.dumps(keyset, indent=2) + "\n")
    (HERE / "checkpoint.json").write_text(json.dumps(cp_export, indent=2) + "\n")
    (HERE / "record.json").write_text(json.dumps(chain[4], indent=2) + "\n")
    cp_del = {"schema": "secruna.checkpoint/v1", "org_id": ORG_ID, "seq": 6, "head_hash": chain[5]["hash"], "first_seq": 1,
              "record_count": 6, "created_at": "2026-12-06T03:00:00.000Z", "previous_checkpoint_hash": sha(jcs(cp_export)),
              "reason": "deletion"}
    assert not list(Draft202012Validator(checkpoint_schema).iter_errors(cp_del))
    statement = {"schema": "secruna.deletion-statement/v1", "org_id": ORG_ID, "org_name_sha256": sha(b"acme"),
                 "requested_at": "2026-11-29T10:00:00.000Z", "scheduled_for": "2026-12-06T10:00:00.000Z",
                 "completed_at": "2026-12-06T10:41:12.000Z",
                 "final_checkpoint": {"seq": 6, "head_hash": chain[5]["hash"],
                                      "envelope_sha256": sha(jcs(sign("application/vnd.secruna.checkpoint.v1+json", cp_del)))},
                 "live_data": {"deleted_at": "2026-12-06T10:41:12.000Z", "tables": 61, "rows_deleted": 18214, "objects_deleted": 3,
                               "secrets_deleted": 2, "identities_erased": 2, "identities_retained_in_use": 0,
                               "signing_keys_scheduled_for_deletion": [ORG_ID + "-bundle-1"]},
                 "backups": {"retention_days": 35, "expire_by": "2027-01-10T10:41:12.000Z",
                             "statement": "Database backups are not edited. They expire by expire_by and are restored only for "
                                          "disaster recovery, after which org.delete runs again for this organisation."},
                 "anchors": {"count": 13, "content": "checkpoint envelopes: organisation id, sequence numbers and hashes; no personal data",
                             "expire_by": "2030-12-07T00:05:00.000Z"},
                 "deployment": "hosted"}
    assert not list(Draft202012Validator(deletion_schema).iter_errors(statement))
    (HERE / "deletion-statement.dsse.json").write_text(
        json.dumps(sign("application/vnd.secruna.deletion-statement.v1+json", statement), indent=2) + "\n")

    results = []

    def check(name, got, want_status, want_reason=None):
        st, det = got
        good = st == want_status and (want_reason is None or det.get("reason") == want_reason)
        results.append(good)
        print(("PASS " if good else "FAIL ") + name + " -> " + st + " " + json.dumps(det))

    check("intact export, with anchor and independent key set", verify_export(out, anchor, keyset), "ok")
    check("intact export verified only against its own embedded key set (SEC-98): not a pass",
          verify_export(out, anchor), "self_consistent")
    lines = jsonl.decode().splitlines()
    mod = json.loads(lines[3]); mod["type"] = "approval.denied"
    check("record 4 modified (type changed)", verify_records(lines[:3] + [json.dumps(mod)] + lines[4:], GENESIS, 1), "failed", "hash_mismatch")
    mod = json.loads(lines[1]); mod["payload"]["bundle_version"] = 13
    check("record 2 payload changed", verify_records([lines[0], json.dumps(mod)] + lines[2:], GENESIS, 1), "failed", "payload_mismatch")
    check("record 3 removed", verify_records(lines[:2] + lines[3:], GENESIS, 1), "failed", "seq_gap_or_reorder")
    check("records 4 and 5 swapped", verify_records(lines[:3] + [lines[4], lines[3]] + lines[5:], GENESIS, 1), "failed", "seq_gap_or_reorder")
    renum = [json.loads(x) for x in lines[:2] + lines[3:]]
    for i, r in enumerate(renum, 1):
        r["seq"] = i
    check("record 3 removed and the rest renumbered", verify_records([json.dumps(r) for r in renum], GENESIS, 1), "failed", "prev_hash_mismatch")
    er = json.loads(lines[5]); del er["payload"]
    check("record 6 payload erased (FR-5.16): chain still verifies, erasure reported", verify_records(lines[:5] + [json.dumps(er)], GENESIS, 1), "ok")
    import shutil, tempfile
    tmp = Path(tempfile.mkdtemp(dir=str(HERE)))
    try:
        shutil.copytree(out, tmp / "t1")
        (tmp / "t1" / "audit-2026-11.jsonl").write_text("\n".join(lines[:5]) + "\n")
        check("last line removed from the exported file (PRD §12.3 criterion 5)", verify_export(tmp / "t1", anchor, keyset), "failed", "file_hash_mismatch")
        shutil.copytree(out, tmp / "t2")
        b = bytearray((tmp / "t2" / "audit-2026-11.csv").read_bytes()); b[40] ^= 1
        (tmp / "t2" / "audit-2026-11.csv").write_bytes(bytes(b))
        check("one byte of the CSV changed", verify_export(tmp / "t2", anchor, keyset), "failed", "file_hash_mismatch")
        shutil.copytree(out, tmp / "t3")
        env = json.loads((tmp / "t3" / "manifest.dsse.json").read_text())
        m = json.loads(base64.b64decode(env["payload"])); m["record_count"] = 5
        env["payload"] = base64.b64encode(jcs(m)).decode()
        (tmp / "t3" / "manifest.dsse.json").write_text(json.dumps(env))
        check("manifest altered", verify_export(tmp / "t3", anchor, keyset), "failed", "manifest_signature")
        # a vendor (or thief of the signing key) rewrites history consistently and re-signs: only the anchor reveals it
        forged = []
        for r in chain:
            p = copy.deepcopy(r["payload"])
            if r["seq"] == 2:
                p["change_comment"] = "(rewritten)"
            append(forged, r["ts"], r["id"], r["type"], r["actor"], p, r.get("subject"))
        fj = "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in forged).encode()
        fm = copy.deepcopy(manifest)
        fm.update(last_hash=forged[-1]["hash"], files=[{"name": "audit-2026-11.jsonl", "sha256": sha(fj), "size_bytes": len(fj), "records": 6}])
        fcp = dict(cp_export, head_hash=forged[-1]["hash"])
        fm["checkpoint"] = sign("application/vnd.secruna.checkpoint.v1+json", fcp)
        (tmp / "t4").mkdir()
        (tmp / "t4" / "audit-2026-11.jsonl").write_bytes(fj)
        (tmp / "t4" / "manifest.dsse.json").write_text(json.dumps(sign("application/vnd.secruna.audit-export.v1+json", fm)))
        check("history rewritten and re-signed with the real key: passes without an anchor", verify_export(tmp / "t4", None, keyset), "ok")
        fs = copy.deepcopy(manifest)
        rogue = Ed25519PrivateKey.generate()
        rpub = rogue.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        fs["keyset"] = copy.deepcopy(keyset); fs["keyset"]["keys"][0]["public_key"] = base64.b64encode(rpub).decode()
        fs["keyset_sha256"] = sha(jcs(fs["keyset"]))
        cpb = jcs(cp_export); cpt = "application/vnd.secruna.checkpoint.v1+json"
        fs["checkpoint"] = {"payloadType": cpt, "payload": base64.b64encode(cpb).decode(),
                            "signatures": [{"keyid": KID, "sig": base64.b64encode(rogue.sign(pae(cpt, cpb))).decode()}]}
        body = jcs(fs); pt = "application/vnd.secruna.audit-export.v1+json"
        renv = {"payloadType": pt, "payload": base64.b64encode(body).decode(),
                "signatures": [{"keyid": KID, "sig": base64.b64encode(rogue.sign(pae(pt, body))).decode()}]}
        shutil.copytree(out, tmp / "t5")
        (tmp / "t5" / "manifest.dsse.json").write_text(json.dumps(renv))
        check("export re-signed with a foreign key that it carries as its own key set (SG-37): not a pass without --keyset",
              verify_export(tmp / "t5"), "self_consistent")
        check("the same re-signed export against the independent key set", verify_export(tmp / "t5", None, keyset), "failed", "manifest_signature")
        check("the same rewritten history against the anchor held by the customer", verify_export(tmp / "t4", anchor, keyset), "failed", "anchor_mismatch")
        bad_anchor = copy.deepcopy(anchor)
        a = json.loads(base64.b64decode(bad_anchor["payload"])); a["head_hash"] = "sha256:" + "11" * 32
        bad_anchor["payload"] = base64.b64encode(jcs(a)).decode()
        check("anchor altered", verify_export(out, bad_anchor, keyset), "failed", "anchor_signature")
        other = Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        ks2 = copy.deepcopy(keyset); ks2["keys"][0]["public_key"] = base64.b64encode(other).decode()
        check("verification with a different independent key set", verify_export(out, anchor, ks2), "failed", "manifest_signature")
    finally:
        shutil.rmtree(tmp)
    print(f"\n{sum(results)} passed, {len(results) - sum(results)} failed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
