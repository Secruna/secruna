#!/usr/bin/env python3
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
"""Writes vectors.jsonl with the reference implementation of the finding fingerprint.

The expected values (canonical, fingerprint, finding_id) are computed by
docs/examples/scan/fingerprint_ref.py and by nothing else; this file only lists the
inputs. Standard library only. Run from anywhere:

    python3 testdata/conformance/fingerprint/gen_vectors.py          # rewrite vectors.jsonl
    python3 testdata/conformance/fingerprint/gen_vectors.py --check  # exit 1 when it would change

Inputs hold only code points below U+0300, on which NFC is the identity: the Go implementation has
no NFC normaliser yet and refuses any other string. Secret spans are byte offsets, which are code
point offsets here because the lines that have spans are ASCII.
"""
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # leave no __pycache__ beside the reference implementation

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "docs" / "examples" / "scan"))
import fingerprint_ref as ref  # noqa: E402

ACME = "github.com/acme/app"
OUT = []


def seg(*names):
    """A str is a member name, an int is an array index."""
    return [{"name": n, "index": False} if isinstance(n, str) else {"name": str(n), "index": True} for n in names]


def add(vid, rule, path, kind, segments=None, home="", line="", spans=(), disc="", occurrence=0, unit=ACME):
    if kind == "key":
        anchor = "key:" + ref.shape_pointer([(s["name"], s["index"]) for s in segments], home or None)
    elif kind == "line":
        anchor = ref.snippet_anchor(ref.normalise_snippet(line, [tuple(s) for s in spans]))
    else:
        anchor = kind + ":"
    canon, fp = ref.fingerprint(rule, path, anchor, disc, occurrence)
    v = {"id": vid, "rule_id": rule, "path": path, "anchor_kind": kind}
    if kind == "key":
        v["segments"] = segments
        if home:
            v["home"] = home
    if kind == "line":
        v["line"] = line
        v["secret_spans"] = [list(s) for s in spans]
    v.update({"discriminator": disc, "occurrence": occurrence, "unit": unit,
              "canonical": canon, "fingerprint": fp, "finding_id": ref.finding_id(unit, fp)})
    OUT.append(v)


# The five rows of the worked-example table of scan-engine section 5.5, in table order.
add("worked-1-scn501-env-key", "SCN-501", ".mcp.json", "key", seg("mcpServers", "linear", "env", "LINEAR_API_KEY"))
add("worked-2-scn101-array-indices", "SCN-101", ".claude/settings.json", "key",
    seg("hooks", "PreToolUse", 0, "hooks", 0), disc="PreToolUse|" + ref.sha256_hex("node .claude/hooks/check.js"))
add("worked-3-scn702-line", "SCN-702", "~/.zshrc", "line",
    line="alias cc='claude --dangerously-skip-permissions'   ", unit="user")
add("worked-4-scn501-second-in-array", "SCN-501", ".mcp.json", "key", seg("mcpServers", "linear", "args", 3), occurrence=1)
add("worked-5-scn704-unit", "SCN-704", ".", "unit")
# Appended vectors.
add("key-escaped-segments", "SCN-501", ".mcp.json", "key", seg("mcpServers", "a/b", "env", "X~Y", "~/"))
add("key-numeric-member-name-is-kept", "SCN-501", ".mcp.json", "key", seg("mcpServers", "0", "args", 0))
add("key-root-pointer", "SCN-501", ".mcp.json", "key", seg())
add("key-home-prefix", "SCN-501", "~/.claude.json", "key",
    seg("projects", "/home/alice/dev/app", "mcpServers", "linear", "env", "API_KEY"), home="/home/alice", unit="user")
add("key-home-itself", "SCN-501", "~/.claude.json", "key",
    seg("projects", "/home/alice", "mcpServers", "linear", "args", 2), home="/home/alice", unit="user")
add("key-home-not-at-a-boundary", "SCN-501", "~/.claude.json", "key",
    seg("projects", "/home/alicette/app", "mcpServers"), home="/home/alice", unit="user")
add("key-latin-1", "SCN-501", "docs/café/.mcp.json", "key", seg("mcpServers", "café", "env", "TOKEN"))
add("key-discriminator-third-duplicate", "SCN-101", ".claude/settings.json", "key",
    seg("hooks", "Stop", 1), disc="Stop|x", occurrence=2)
add("line-secret-span", "SCN-702", "~/.zshrc", "line", line="export API_TOKEN=VALUE-ONE", spans=[(17, 26)], unit="user")
add("line-secret-span-other-value-same-anchor", "SCN-702", "~/.zshrc", "line",
    line="\texport   API_TOKEN=OTHER-VALUE-TWO\r\n", spans=[(20, 35)], unit="user")
add("line-two-spans", "SCN-702", ".envrc", "line", line="A=VALUE-ONE B=VALUE-TWO", spans=[(2, 11), (14, 23)])
add("line-white-space", "SCN-702", ".envrc", "line", line="\x1c   a \t\t b  c \x0b\x0c d \u0085\x1f")
add("line-empty", "SCN-702", ".envrc", "line", line="   ")
add("line-second-duplicate", "SCN-702", "~/.zshrc", "line",
    line="alias cc='claude --dangerously-skip-permissions'", occurrence=1, unit="user")
add("file-anchor", "SCN-704", "AGENTS.md", "file")
add("file-anchor-discriminator", "SCN-704", "AGENTS.md", "file", disc="section|2")
add("unit-anchor-user-unit", "SCN-704", ".", "unit", unit="user")


def main() -> int:
    by_id = {v["id"]: v for v in OUT}
    same = ("line-secret-span", "line-secret-span-other-value-same-anchor")
    if by_id[same[0]]["canonical"] != by_id[same[1]]["canonical"]:
        print("the two secret-span vectors must share one canonical object", file=sys.stderr)
        return 1
    text = "".join(json.dumps(v, ensure_ascii=True, separators=(",", ":")) + "\n" for v in OUT)
    target = HERE / "vectors.jsonl"
    if "--check" in sys.argv[1:]:
        if not target.exists() or target.read_text(encoding="utf-8") != text:
            print("vectors.jsonl differs from the reference implementation", file=sys.stderr)
            return 1
        print(f"{len(OUT)} vectors match the reference implementation")
        return 0
    target.write_text(text, encoding="utf-8")
    print(f"{len(OUT)} vectors written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
