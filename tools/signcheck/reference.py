# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
"""C.9 test adapter; stdin/stdout JSON only.

The bundle script is loaded under another module name, so its `if __name__ == "__main__"` guard keeps its
generator (the only code that writes files) from running; the Go driver checks that no file changes.

An audit hook refuses sockets, name resolution and child processes, before any other module is loaded. It sees the
calls of Python code, not system calls that a native library makes itself."""
import sys


def offline(event, _args):
    if event.startswith("socket.") or event in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.fork", "os.forkpty"):
        raise RuntimeError(event + " refused in the reference adapter")


sys.addaudithook(offline)

import base64
import copy
import hashlib
import importlib.util
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

source = Path(__file__).resolve().parents[2] / "docs/examples/bundle/gen_bundle_examples.py"
spec = importlib.util.spec_from_file_location("bundle_reference", source)
ref = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ref)


def verify(env, keyset, algorithm):
    if algorithm == "ed25519":
        # ref.verify raises on a bad signature and exits without an acceptable one; only the decoded payload,
        # returned as a JSON object, counts as acceptance.
        got = ref.verify(env, keyset, "bundle")
        if not isinstance(got, dict) or got != json.loads(base64.b64decode(env["payload"])):
            raise AssertionError("reference verify did not return the payload")
        return got
    if algorithm != "ecdsa-p256-sha256":
        raise ValueError("unknown algorithm")
    key = keyset["keys"][0]
    assert key["alg"] == algorithm and key["kid"] == env["signatures"][0]["keyid"]
    public = serialization.load_der_public_key(base64.b64decode(key["public_key"]))
    assert isinstance(public, ec.EllipticCurvePublicKey) and isinstance(public.curve, ec.SECP256R1)
    body = base64.b64decode(env["payload"])
    digest = hashlib.sha256(ref.pae(env["payloadType"], body)).digest()
    public.verify(base64.b64decode(env["signatures"][0]["sig"]), digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    return json.loads(body)


result = []
for vector in json.load(sys.stdin):
    env, ks, alg = vector["envelope"], vector["keyset"], vector["algorithm"]
    body = verify(env, ks, alg)
    for field in ("payload", "payloadType"):
        changed = copy.deepcopy(env)
        if field == "payload":
            raw = bytearray(base64.b64decode(env[field]))
            raw[len(raw) // 2] ^= 1
            changed[field] = base64.b64encode(raw).decode()
        else:
            raw = bytearray(env[field].encode())
            raw[-1] ^= 1
            changed[field] = raw.decode()
        try:
            verify(changed, ks, alg)
        except InvalidSignature:
            pass
        else:
            raise AssertionError("mutation accepted")
    if alg == "ed25519":
        signed = ref.sign(env["payloadType"], body)
        _, public = ref.key()
        kid = ref.KID
    else:
        scalar = int.from_bytes(hashlib.sha256(b"secruna-public-test-python-p256-fixture").digest(), "big")
        private = ec.derive_private_key(scalar, ec.SECP256R1())
        public = private.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        kid = "test-python-p256"
        signed = copy.deepcopy(env)
        digest = hashlib.sha256(ref.pae(env["payloadType"], base64.b64decode(env["payload"]))).digest()
        sig = private.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256()), deterministic_signing=True))
        signed["signatures"] = [{"keyid": kid, "sig": base64.b64encode(sig).decode()}]
    keyset = {"schema": "secruna.keyset/v1", "keys": [{"kid": kid, "alg": alg, "purpose": "bundle",
        "public_key": base64.b64encode(public).decode(), "not_before": "2026-01-01T00:00:00.000Z", "not_after": "2027-12-31T23:59:59.999Z"}]}
    result.append({"algorithm": alg, "envelope": signed, "keyset": keyset})
json.dump(result, sys.stdout)
