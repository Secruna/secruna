#!/usr/bin/env python3
"""Generates the bundle, membership and key-set schemas and signed examples (policy-language Part C).

Run with the documentation virtual environment (needs: jsonschema, cryptography, pyyaml):
    python gen_bundle_examples.py
Writes ../../schemas/{bundle,membership,keyset}-v1.schema.json and the example files beside this script.
The signing key is a TEST key derived from a public seed. It must never be trusted by any build."""
import base64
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
import mcpid_ref  # noqa: E402  (RFC 8785 canonicalisation used by every Secruna reference script)

SHA = {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"}
TS = {"type": "string", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3}Z$"}
B32 = "[0-9a-hjkmnp-tv-z]{26}"
ident = lambda p: {"type": "string", "pattern": f"^{p}_{B32}$"}
NAME = {"type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,63}$"}
SEMVER = {"type": "string", "pattern": "^[0-9]+\\.[0-9]+\\.[0-9]+$"}

keyset_schema = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://schemas.secruna.com/keyset/v1.json",
    "title": "Secruna public key set (secruna.keyset/v1)",
    "type": "object", "required": ["schema", "keys"], "additionalProperties": False,
    "properties": {
        "schema": {"const": "secruna.keyset/v1"},
        "org_id": ident("org"),
        "issued_at": TS,
        "note": {"type": "string", "maxLength": 300},
        "keys": {"type": "array", "minItems": 1, "maxItems": 16, "items": {
            "type": "object", "additionalProperties": False,
            "required": ["kid", "alg", "purpose", "public_key", "not_before", "not_after"],
            "properties": {
                "kid": {"type": "string", "pattern": "^[A-Za-z0-9_.-]{1,96}$"},
                "alg": {"enum": ["ed25519", "ecdsa-p256-sha256"]},
                "purpose": {"enum": ["bundle", "audit", "feed", "licence"]},
                "public_key": {"type": "string", "contentEncoding": "base64", "maxLength": 200,
                               "description": "ed25519: the 32 raw bytes; ecdsa-p256-sha256: SubjectPublicKeyInfo DER."},
                "not_before": TS, "not_after": TS, "revoked_at": TS,
            }}},
    },
}

bundle_schema = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://schemas.secruna.com/bundle/v1.json",
    "title": "Secruna policy bundle (secruna.bundle/v1)",
    "type": "object", "additionalProperties": False,
    "required": ["schema", "org_id", "bundle_version", "created_at", "published_by", "change_comment",
                 "policy_language", "min_guard_version", "approver_groups", "documents", "rollout"],
    "properties": {
        "schema": {"const": "secruna.bundle/v1"},
        "id": ident("bnd"),
        "org_id": ident("org"),
        "bundle_version": {"type": "integer", "minimum": 1},
        "created_at": TS,
        "published_by": ident("usr"),
        "change_comment": {"type": "string", "minLength": 1, "maxLength": 500},
        "rollback_of": {"type": "integer", "minimum": 1,
                        "description": "Informational: the bundle_version whose content this bundle restores."},
        "policy_language": {"const": 1},
        "min_guard_version": SEMVER,
        "approver_groups": {"type": "array", "items": NAME, "uniqueItems": True, "maxItems": 200},
        "documents": {"type": "array", "minItems": 1, "maxItems": 64, "items": {
            "type": "object", "additionalProperties": False,
            "required": ["id", "policy_id", "kind", "version", "sha256", "content"],
            "properties": {
                "id": ident("pv"),
                "policy_id": ident("pol"),
                "kind": {"enum": ["org", "team"]},
                "team_id": ident("team"),
                "team_name": NAME,
                "version": {"type": "integer", "minimum": 1},
                "sha256": SHA,
                "content": {"type": "string", "maxLength": 262144,
                            "description": "The policy document (secruna.policy/v1) as UTF-8 YAML text."},
            },
            "allOf": [{"if": {"properties": {"kind": {"const": "team"}}},
                       "then": {"required": ["team_id", "team_name"]}}],
        }},
        "rollout": {"type": "array", "minItems": 1, "maxItems": 16, "items": {
            "type": "object", "additionalProperties": False, "required": ["teams", "org_policy", "overlays", "mode"],
            "properties": {
                "teams": {"oneOf": [{"const": "all"},
                                    {"type": "array", "items": ident("team"), "minItems": 1, "uniqueItems": True}]},
                "org_policy": ident("pv"),
                "overlays": {"type": "object", "propertyNames": {"pattern": f"^team_{B32}$"},
                             "additionalProperties": ident("pv")},
                "mode": {"enum": ["observe", "enforce"]},
            }}},
    },
}

membership_schema = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://schemas.secruna.com/membership/v1.json",
    "title": "Secruna device membership document (secruna.membership/v1)",
    "type": "object", "additionalProperties": False,
    "required": ["schema", "org_id", "device_id", "user_id", "teams", "issued_at", "valid_until", "bundle_version",
                 "settings"],
    "properties": {
        "schema": {"const": "secruna.membership/v1"},
        "org_id": ident("org"), "device_id": ident("dev"), "user_id": ident("usr"),
        "user_display": {"type": "string", "maxLength": 200},
        "teams": {"type": "array", "maxItems": 64, "items": {
            "type": "object", "additionalProperties": False, "required": ["id", "name"],
            "properties": {"id": ident("team"), "name": NAME}}},
        "issued_at": TS, "valid_until": TS,
        "bundle_version": {"type": "integer", "minimum": 0,
                           "description": "Current published bundle version; 0 when none is published."},
        "settings": {
            "type": "object", "additionalProperties": False,
            "required": ["policy_fetch_interval_s", "max_upload_detail", "min_guard_version",
                         "refuse_approvals_below_min"],
            "properties": {
                "policy_fetch_interval_s": {"type": "integer", "minimum": 60, "maximum": 3600},
                "max_upload_detail": {"enum": ["minimal", "standard"]},
                "min_guard_version": SEMVER,
                "refuse_approvals_below_min": {"type": "boolean"},
                "emergency_blocked_until": TS,
            }},
        "policy": {
            "type": "object", "additionalProperties": False,
            "description": "Organisation policy settings that travel with the membership (SG-43, SEC-159).",
            "properties": {
                "max_age_hours": {"type": "integer", "minimum": 24, "maximum": 8760,
                                  "description": "organisations.policy_max_age_hours. Absent: no limit. Beyond it "
                                                 "unattended sessions are Blocked and interactive Asks carry a "
                                                 "warning (guard-runtime.md §14.5)."},
            }},
        "keyset": {"type": "object", "description": "DSSE envelope of a secruna.keyset/v1 document (key rotation).",
                   "required": ["payloadType", "payload", "signatures"]},
    },
}

ORG = "org_01jcz8p4m2n6q8r0s2t4v6w8x0"
T_PAY = "team_01jd0a1b2c3d4e5f6g7h8j9k0m"
T_DOC = "team_01jd0a1b2c3d4e5f6g7h8j9k1n"
KID = f"{ORG}-bundle-1"


def pae(ptype: str, body: bytes) -> bytes:
    t = ptype.encode()
    return b"DSSEv1 " + str(len(t)).encode() + b" " + t + b" " + str(len(body)).encode() + b" " + body


def key():
    seed = hashlib.sha256(b"secruna-bundle-TEST-ONLY-key-do-not-trust").digest()
    k = Ed25519PrivateKey.from_private_bytes(seed)
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return k, pub


def sign(ptype: str, payload: dict) -> dict:
    k, _ = key()
    body = mcpid_ref.jcs(payload).encode("utf-8")
    return {"payloadType": ptype, "payload": base64.b64encode(body).decode(),
            "signatures": [{"keyid": KID, "sig": base64.b64encode(k.sign(pae(ptype, body))).decode()}]}


def verify(env: dict, keyset: dict, purpose: str) -> dict:
    body = base64.b64decode(env["payload"])
    for s in env["signatures"]:
        for kk in keyset["keys"]:
            if kk["kid"] == s["keyid"] and kk["purpose"] == purpose:
                Ed25519PublicKey.from_public_bytes(base64.b64decode(kk["public_key"])).verify(
                    base64.b64decode(s["sig"]), pae(env["payloadType"], body))
                return json.loads(body)
    raise SystemExit("no acceptable signature")


def doc(pv, pol, kind, version, path, **extra):
    text = (ARCH / "examples" / "policy" / path).read_text(encoding="utf-8")
    d = {"id": pv, "policy_id": pol, "kind": kind, "version": version,
         "sha256": "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest(), "content": text}
    d.update(extra)
    return d


def main():
    sch = ARCH / "schemas"
    for name, s in (("keyset", keyset_schema), ("bundle", bundle_schema), ("membership", membership_schema)):
        Draft202012Validator.check_schema(s)
        (sch / f"{name}-v1.schema.json").write_text(json.dumps(s, indent=2) + "\n", encoding="utf-8")
    _, pub = key()
    keyset = {"schema": "secruna.keyset/v1", "org_id": ORG, "issued_at": "2026-11-01T00:00:00.000Z",
              "note": "TEST key derived from a public seed for documentation examples only.",
              "keys": [{"kid": KID, "alg": "ed25519", "purpose": "bundle",
                        "public_key": base64.b64encode(pub).decode(),
                        "not_before": "2026-11-01T00:00:00.000Z", "not_after": "2027-11-01T00:00:00.000Z"}]}
    pv_org11, pv_org12 = "pv_01jd2r0a0a0a0a0a0a0a0a0a0b", "pv_01jd3s0a0a0a0a0a0a0a0a0a0c"
    pv_pay, pv_docs = "pv_01jd3s0a0a0a0a0a0a0a0a0a0d", "pv_01jd3s0a0a0a0a0a0a0a0a0a0e"
    bundle = {
        "schema": "secruna.bundle/v1", "id": "bnd_01jd3t5k7m9p1r3t5v7x9z1b3d", "org_id": ORG, "bundle_version": 12,
        "created_at": "2026-11-22T09:30:00.000Z", "published_by": "usr_01jcz9a3b5c7d9e1f3g5h7j9k1",
        "change_comment": "Route pushes to protected branches to the leads group; payments first.",
        "policy_language": 1, "min_guard_version": "0.1.0",
        "approver_groups": ["leads", "payments-leads", "platform"],
        "documents": [
            doc(pv_org11, "pol_01jd0b0a0a0a0a0a0a0a0a0a0a", "org", 11, "10-observe-rollout.yaml"),
            doc(pv_org12, "pol_01jd0b0a0a0a0a0a0a0a0a0a0a", "org", 12, "02-org-approvers.yaml"),
            doc(pv_pay, "pol_01jd0b0a0a0a0a0a0a0a0a0a0f", "team", 3, "08a-team-payments.yaml",
                team_id=T_PAY, team_name="payments"),
            doc(pv_docs, "pol_01jd0b0a0a0a0a0a0a0a0a0a0g", "team", 2, "08b-team-docs.yaml",
                team_id=T_DOC, team_name="docs"),
        ],
        "rollout": [
            {"teams": [T_PAY], "org_policy": pv_org12, "overlays": {T_PAY: pv_pay}, "mode": "enforce"},
            {"teams": "all", "org_policy": pv_org11, "overlays": {T_DOC: pv_docs}, "mode": "observe"},
        ],
    }
    membership = {
        "schema": "secruna.membership/v1", "org_id": ORG, "device_id": "dev_01jd3m9x7k2q4w8e6r5t1y0v9z",
        "user_id": "usr_01jcz9a3b5c7d9e1f3g5h7j9k1", "user_display": "dev@acme.example",
        "teams": [{"id": T_PAY, "name": "payments"}],
        "issued_at": "2026-11-22T14:31:06.000Z", "valid_until": "2026-11-23T14:31:06.000Z", "bundle_version": 12,
        "settings": {"policy_fetch_interval_s": 300, "max_upload_detail": "standard", "min_guard_version": "0.1.0",
                     "refuse_approvals_below_min": False},
        "policy": {"max_age_hours": 72},
    }
    for name, s, d in (("keyset", keyset_schema, keyset), ("bundle", bundle_schema, bundle),
                       ("membership", membership_schema, membership)):
        errs = list(Draft202012Validator(s).iter_errors(d))
        assert not errs, (name, errs[0].message)
    b_env = sign("application/vnd.secruna.bundle.v1+json", bundle)
    m_env = sign("application/vnd.secruna.membership.v1+json", membership)
    assert verify(b_env, keyset, "bundle") == bundle and verify(m_env, keyset, "bundle") == membership
    tampered = json.loads(json.dumps(b_env))
    raw = bytearray(base64.b64decode(tampered["payload"]))
    raw[raw.index(b'"mode":"observe"') + 8:raw.index(b'"mode":"observe"') + 15] = b"enforce"
    tampered["payload"] = base64.b64encode(bytes(raw)).decode()
    try:
        verify(tampered, keyset, "bundle")
        raise SystemExit("tampered bundle verified: reference verifier is broken")
    except Exception as e:  # noqa: BLE001
        if isinstance(e, SystemExit):
            raise
        tamper_result = type(e).__name__
    out = {"test-keyset.json": keyset, "bundle.json": bundle, "bundle.dsse.json": b_env,
           "membership.json": membership, "membership.dsse.json": m_env, "bundle.tampered.dsse.json": tampered}
    for fn, d in out.items():
        (HERE / fn).write_text(json.dumps(d, indent=2) + "\n", encoding="utf-8")
    eff = {"v": 1, "engine": {"classify_table": 1, "secret_patterns": 1, "builtin_rules": 1},
           "layers": [{"layer": "org", "qualifier": "org", "sha256": bundle["documents"][1]["sha256"], "mode": "enforce"},
                      {"layer": "team", "qualifier": "team:payments", "sha256": bundle["documents"][2]["sha256"],
                       "mode": "enforce"},
                      {"layer": "user", "qualifier": "user",
                       "sha256": "sha256:" + hashlib.sha256(b"version: 1\nname: mine\n").hexdigest(), "mode": "observe"}]}
    ph = "sha256:" + hashlib.sha256(mcpid_ref.jcs(eff).encode()).hexdigest()
    (HERE / "policy-hash-example.json").write_text(json.dumps({"input": eff, "policy_hash": ph}, indent=2) + "\n")
    print("schemas valid; examples valid; signatures verify; tampered bundle rejected:", tamper_result)
    print("bundle payload bytes:", len(base64.b64decode(b_env["payload"])), "policy_hash:", ph)


if __name__ == "__main__":
    main()
