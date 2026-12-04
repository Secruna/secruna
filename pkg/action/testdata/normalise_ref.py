#!/usr/bin/env python3
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
"""Reference digests for testdata/conformance/action-normalise.jsonl, computed without the Go code.

The expected Actions of that file are the design examples of docs/examples/classification/actions.
Their fingerprint binds the working directory, and two of their input digests bind a path under the home
directory. The examples were computed for a home directory that the repository may not name (tools/repo-checks
ownerids; the vectors carry {HOME} and {home} instead), so this script recomputes, for the home directory of the
conformance runner (HOME below, the constant vectorHome of pkg/action/normalise_test.go):

    expect.input_sha256  SHA-256 over the JCS form of the action input (guard-classification section 2.1):
                         the tool_input object; for Cursor beforeMCPExecution the object inside the tool_input
                         string; for Cursor beforeShellExecution the object {command, cwd}
    expect.fingerprint   the version-1 action fingerprint of conventions section 4.2 (design notes, private)

Every other member of a vector is left as it is. Standard library only. Run from anywhere:

    python3 pkg/action/testdata/normalise_ref.py          # rewrite the two members in the vector file
    python3 pkg/action/testdata/normalise_ref.py --check  # exit 1 when it would change

The JCS below covers what the inputs use: objects, arrays, strings, integers, true, false.
"""
import hashlib
import json
import sys
from pathlib import Path

VECTORS = Path(__file__).resolve().parents[3] / "testdata" / "conformance" / "action-normalise.jsonl"
HOME = "/Volumes/Work/Dev"


def jcs(v) -> str:
    if v is True or v is False:
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[" + ",".join(jcs(x) for x in v) + "]"
    if isinstance(v, dict):
        keys = sorted(v, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(jcs(k) + ":" + jcs(v[k]) for k in keys) + "}"
    raise TypeError(f"no canonical form here for {type(v).__name__}")


def digest(v) -> str:
    return "sha256:" + hashlib.sha256(jcs(v).encode("utf-8")).hexdigest()


def substituted(vector: dict) -> dict:
    """The vector as the runner sees it: placeholders replaced, the secret joined from its parts."""
    text = json.dumps(vector, ensure_ascii=False)
    for token, value in (("{HOME}", HOME), ("{home}", HOME.lower()), ("{SECRET}", "".join(vector.get("parts", [])))):
        text = text.replace(token, value)
    return json.loads(text)


def action_input(stdin: dict, event: str) -> dict:
    tool_input = stdin.get("tool_input")
    if isinstance(tool_input, dict):
        return tool_input
    if isinstance(tool_input, str):
        return json.loads(tool_input)
    if event == "beforeShellExecution":
        return {"command": stdin["command"], "cwd": stdin["cwd"]}
    raise ValueError("no action input")


def recompute(line: str) -> str:
    vector = json.loads(line)
    if "expect" not in vector:
        return line
    seen = substituted(vector)
    want = seen["expect"]
    input_sha256 = digest(action_input(seen["stdin"], seen["event"]))
    fingerprint = digest({
        "v": 1, "client": want["client"], "kind": want["kind"], "native_tool": want["native_tool"],
        "input_sha256": input_sha256, "cwd": want["cwd"], "repo_remote": want["repo"]["remote"],
        "session_mode": want["session"]["mode"],
    })
    vector["expect"]["input_sha256"] = input_sha256
    vector["expect"]["fingerprint"] = fingerprint
    return json.dumps(vector, ensure_ascii=False)


def main() -> int:
    old = VECTORS.read_text(encoding="utf-8")
    new = "".join(recompute(line) + "\n" for line in old.splitlines())
    if "--check" in sys.argv[1:]:
        if new != old:
            print(f"{VECTORS.name} is not what normalise_ref.py computes", file=sys.stderr)
            return 1
        return 0
    VECTORS.write_text(new, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
