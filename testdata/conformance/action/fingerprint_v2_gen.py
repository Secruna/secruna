#!/usr/bin/env python3
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
"""Writes fingerprint-v2.jsonl: the vectors of the version-2 action fingerprint.

The expected values are computed with the reference canonicaliser of
docs/examples/mcpid/mcpid_ref.py (jcs) and SHA-256, and by nothing else; this file
only lists the inputs. Standard library only. Run from anywhere:

    python3 testdata/conformance/action/fingerprint_v2_gen.py
"""
import hashlib
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # leave no __pycache__ beside the reference implementation

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "docs" / "examples" / "mcpid"))
import mcpid_ref as ref  # noqa: E402


def h(s):
    return "sha256:" + hashlib.sha256(s.encode("utf-8")).hexdigest()


def hx(seed, n=64):
    return (hashlib.sha256(seed.encode()).hexdigest() * 2)[:n]


ENV_LIST = ["AWS_PROFILE", "AWS_REGION", "AWS_ROLE_ARN", "KUBECONFIG", "KUBECTL_CONTEXT", "GOOGLE_CLOUD_PROJECT",
            "ARM_SUBSCRIPTION_ID", "NPM_CONFIG_REGISTRY", "DOCKER_HOST", "GH_HOST"]


def set_env(env):
    return dict((k, v) for k, v in env.items() if k in ENV_LIST and v != "")


def env_sha(env):
    return h(ref.jcs(set_env(env)))


PUSH = dict(client="claude-code", kind="shell", native_tool="Bash",
            input_sha256="sha256:42af724ac992ba6cf17f09474505f6cb4ae9e056d9ed0f61cd07e51bf6f938b9",
            cwd="/volumes/work/dev/src/app",
            repo_remote="github.com/acme/app", session_mode="interactive")
RUN = dict(PUSH, input_sha256="sha256:" + hx("deploy"), cwd="/home/alice/src/app")
MCP = dict(client="cursor", kind="mcp_call", native_tool="MCP:files/write_file", input_sha256="sha256:" + hx("mcp"),
           cwd="/home/alice/src/app", repo_remote="<local>", session_mode="unattended")
E1 = dict(AWS_PROFILE="payments-prod")
HEAD = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
SSH = "ssh://git@github.com/acme/app.git"
FA = dict(path="deploy.sh", sha256="sha256:" + hx("file-a"))
FB = dict(path="scripts/release.sh", sha256="sha256:" + hx("file-b"))
LAUNCH = "sl1:0123456789abcdefghjkmnpqrs"
E = env_sha(dict())

OUT = []


def ok(i, why, action, bindings, env=None, differs=None):
    row = dict(id=i, why=why, action=action)
    expect = dict(fingerprint=h(ref.jcs(dict(action, v=1))), bindings_sha256=h(ref.jcs(bindings)),
                  fingerprint_v2=h(ref.jcs(dict(action, v=2, bindings=bindings))))
    if env is not None:
        assert bindings["env.sha256"] == env_sha(env)
        row["env"] = env
        expect["env_names"] = sorted(set_env(env))
    row["bindings"] = bindings
    if differs:
        row["differs_from"] = differs
    row["expect"] = expect
    OUT.append(row)


def bad(i, why, bindings):
    OUT.append(dict(id=i, why=why, action=RUN, bindings=bindings, expect=dict(error=True)))


def git(head=HEAD, remote=SSH, env=E1):
    return {"git.head": head, "git.remote_url": remote, "env.sha256": env_sha(env)}


ok("FP2-01", "the bindings of the worked example (git push in a work tree, one set variable of the list) on the action "
   "of ACT-claude-code-bash-git-push in action-normalise.jsonl, whose working directory differs from the worked "
   "example's (FP2-13)", PUSH, git(), env=E1)
ok("FP2-02", "a commit added after the request: only git.head differs from FP2-01", PUSH, git(head=hx("next", 40)),
   differs="FP2-01")
ok("FP2-03", "the remote changed after the request: only git.remote_url differs from FP2-01", PUSH,
   git(remote="ssh://git@git.example.com/mallory/app.git"), differs="FP2-01")
ok("FP2-04", "another cloud profile: only env.sha256 differs from FP2-01", PUSH,
   git(env=dict(AWS_PROFILE="payments-dev")), env=dict(AWS_PROFILE="payments-dev"), differs="FP2-01")
ok("FP2-05", "no variable of the list is set: env.sha256 is the digest of the empty object; variables outside the "
   "list and empty values are not read", RUN, {"env.sha256": E},
   env=dict(HOME="/home/alice", PATH="/usr/bin", AWS_REGION=""))
TWO = dict(KUBECONFIG="/home/alice/.kube/prod", AWS_PROFILE="payments-prod", EDITOR="vi")
ok("FP2-06", "two variables of the list are set", RUN, {"env.sha256": env_sha(TWO)}, env=TWO)
ok("FP2-07", "a script and its first path argument inside the workspace, sorted by path", RUN,
   {"file.sha256": [FA, FB], "env.sha256": E})
ok("FP2-08", "the script was edited after the request: one file digest differs from FP2-07", RUN,
   {"file.sha256": [dict(FA, sha256="sha256:" + hx("file-a-edited")), FB], "env.sha256": E}, differs="FP2-07")
ok("FP2-09", "a bound file is larger than 1 MiB or more than eight apply: file.unbound replaces file.sha256", RUN,
   {"file.unbound": True, "env.sha256": E}, differs="FP2-07")
ok("FP2-10", "a local MCP call with the launch id and the tool hash", MCP,
   {"mcp.launch_id": LAUNCH, "mcp.tool_hash": "sha256:" + hx("tool"), "env.sha256": E})
ok("FP2-11", "a local MCP call whose tool hash is not known: the member is absent", MCP,
   {"mcp.launch_id": LAUNCH, "env.sha256": E}, differs="FP2-10")
ok("FP2-12", "a remote URL outside ASCII is hashed as UTF-8 without escapes", PUSH,
   git(remote="https://git.example.com/acme/répo.git"), differs="FP2-01")
# The published worked example: its cwd "~" is the home /users/dev/src/app of the design. The expected
# values are computed here like every other vector and must equal the values the example file publishes.
WORKED = json.loads((HERE.parents[2] / "docs" / "examples" / "classification" / "actions" /
                     "claude-code-bash-git-push-bindings.json").read_text(encoding="utf-8"))
ok("FP2-13", "the worked example docs/examples/classification/actions/claude-code-bash-git-push-bindings.json "
   "with its home expanded: the published version-1 and version-2 fingerprints", dict(PUSH, cwd="/users/dev/src/app"),
   git(), env=E1)
assert OUT[-1]["bindings"] == WORKED["bindings"], "FP2-13 bindings differ from the worked example"
assert OUT[-1]["expect"]["fingerprint"] == WORKED["fingerprint"], "FP2-13 version 1 differs from the worked example"
assert OUT[-1]["expect"]["fingerprint_v2"] == WORKED["fingerprint_v2"], "FP2-13 version 2 differs from the worked example"

bad("FP2-E01", "env.sha256 always applies: bindings without it give no fingerprint",
    {"git.head": HEAD, "git.remote_url": SSH})
bad("FP2-E02", "git.head is not a full commit id", {"git.head": "4b825dc", "git.remote_url": SSH, "env.sha256": E})
bad("FP2-E03", "git.remote_url without git.head", {"git.remote_url": SSH, "env.sha256": E})
bad("FP2-E04", "file.sha256 together with file.unbound", {"file.sha256": [FA], "file.unbound": True, "env.sha256": E})
bad("FP2-E05", "file.unbound is true or absent, never false", {"file.unbound": False, "env.sha256": E})
bad("FP2-E06", "file.sha256 is not sorted by path", {"file.sha256": [FB, FA], "env.sha256": E})
NINE = [dict(path="f%d.sh" % n, sha256="sha256:" + hx("f%d" % n)) for n in range(9)]
bad("FP2-E07", "more than eight files", {"file.sha256": NINE, "env.sha256": E})
bad("FP2-E08", "a file digest that is not sha256: and 64 hexadecimal characters",
    {"file.sha256": [dict(FA, sha256="sha256:abc")], "env.sha256": E})
bad("FP2-E09", "mcp.tool_hash without mcp.launch_id", {"mcp.tool_hash": "sha256:" + hx("tool"), "env.sha256": E})

ORIGIN = ("new: the version-2 action fingerprint with content bindings; FP2-13 is the published worked example "
          "(docs/examples/classification/actions/claude-code-bash-git-push-bindings.json, home /users/dev) and the "
          "generator asserts its published values; FP2-01 carries the same bindings on the action of "
          "ACT-claude-code-bash-git-push in action-normalise.jsonl and reproduces its version-1 fingerprint. "
          "Expected values computed with the reference canonicaliser docs/examples/mcpid/mcpid_ref.py (jcs) and "
          "SHA-256, not with the Go implementation. Synthetic homes /users/dev, /volumes/work/dev and /home/alice, placeholder "
          "organisation acme, hosts github.com and example.com, digests derived from fixed labels")
PROVENANCE = dict(provenance=dict(origin=ORIGIN, date="2026-12-06", reviewed_for_client_names=True,
                                  reviewed_for_confidential_content=True))

with open(HERE / "fingerprint-v2.jsonl", "w", encoding="utf-8") as f:
    for row in [PROVENANCE] + OUT:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")
