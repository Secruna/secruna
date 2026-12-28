#!/usr/bin/env python3
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
"""Reference values for TestFingerprintGolden, computed without the Go code.

input_sha256 and the version-1 action fingerprint of conventions section 4.2 (design notes, private):
SHA-256 over RFC 8785 (JCS) bytes, rendered as "sha256:" and 64 hexadecimal characters. Standard
library only. Run from anywhere:

    python3 pkg/action/testdata/fingerprint_ref.py          # rewrite fingerprint_golden.jsonl
    python3 pkg/action/testdata/fingerprint_ref.py --check  # exit 1 when it would change

The JCS below covers what the inputs use: objects, arrays, strings, integers, true, false. It
refuses floating point numbers and null, which no input here contains.
"""
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ACME = "github.com/acme/app"
CWD = "/home/alice/src/app"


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


def case(cid, client, kind, native_tool, tool_input, cwd=CWD, repo_remote=ACME, session_mode="interactive"):
    """tool_input is the raw tool input object of the client."""
    out = {"id": cid, "tool_input": tool_input, "client": client, "kind": kind, "native_tool": native_tool,
           "input_sha256": digest(tool_input), "cwd": cwd, "repo_remote": repo_remote, "session_mode": session_mode}
    out["fingerprint"] = digest({"v": 1, **{k: out[k] for k in (
        "client", "kind", "native_tool", "input_sha256", "cwd", "repo_remote", "session_mode")}})
    return out


PUSH = {"command": "git push origin feature/x"}
CASES = [
    # The tool inputs of three design examples (docs/examples/classification/actions); their
    # input_sha256 comes out as those examples publish it. The first two publish the input as
    # mcp.args. The third publishes the command only: the description was found by matching the
    # published digest.
    case("example-cursor-mcp-linear", "cursor", "mcp_call", "MCP:create_issue", {"title": "x", "team": "ENG"}),
    case("example-claude-code-mcp-github", "claude-code", "mcp_call", "mcp__github__create_pull_request",
         {"owner": "acme", "repo": "app", "title": "Fix login", "head": "feature/x", "base": "main"}),
    case("example-claude-code-bash-git-push", "claude-code", "shell", "Bash", {**PUSH, "description": "Push branch"}),
    case("shell-interactive", "claude-code", "shell", "Bash", PUSH),
    case("shell-unattended", "claude-code", "shell", "Bash", PUSH, session_mode="unattended"),
    case("shell-local-repository", "codex", "shell", "shell", PUSH, repo_remote="<local>"),
    case("shell-outside-a-repository", "codex", "shell", "shell", PUSH, cwd="/", repo_remote="<none>"),
    case("file-write-windows-path", "cursor", "file_write", "Write",
         {"file_path": "c:/work/app/a.txt", "content": "line 1\nline 2\t\"quoted\" \\ \u0001"}, cwd="c:/work/app"),
    case("nested-input-integers-and-booleans", "claude-code", "other", "TodoWrite",
         {"todos": [{"id": 1, "done": False}, {"id": 2, "done": True}], "limit": -3, "empty": {}, "none": []}),
    # Member names that sort differently by UTF-16 code unit (JCS) and by code point.
    case("member-order-is-utf-16", "claude-code", "net_fetch", "WebFetch",
         {"\ufb33": 1, "\U0001f600": 2, "\u00f6": "caf\u00e9", "url": "https://example.com/"},
         cwd="/home/alice/caf\u00e9"),
    case("empty-input-object", "claude-code", "subagent", "Task", {}),
]


def main() -> int:
    text = "".join(json.dumps(c, ensure_ascii=True, separators=(",", ":")) + "\n" for c in CASES)
    target = HERE / "fingerprint_golden.jsonl"
    if "--check" in sys.argv[1:]:
        if not target.exists() or target.read_text(encoding="utf-8") != text:
            print("fingerprint_golden.jsonl differs from the reference values", file=sys.stderr)
            return 1
        print(f"{len(CASES)} golden cases match the reference values")
        return 0
    target.write_text(text, encoding="utf-8")
    print(f"{len(CASES)} golden cases written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
