#!/usr/bin/env python3
"""Reference implementation of the Secruna Scan finding fingerprint (secruna.scan/v1, fingerprint v1).

Specification: scan-engine, section "Fingerprint". Standard library only.
Run it to print the worked examples that the document quotes:

    python3 fingerprint_ref.py
"""
from __future__ import annotations

import hashlib
import re
import sys
import unicodedata
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "mcpid"))
from mcpid_ref import jcs  # noqa: E402  (same RFC 8785 implementation as pkg/mcpid vectors)


def nfc(s: str) -> str:
    return unicodedata.normalize("NFC", s)


def escape_segment(seg: str) -> str:
    return seg.replace("~", "~0").replace("/", "~1")


def shape_pointer(segments: list[tuple[str, bool]], home: str | None = None) -> str:
    """segments: (name, is_array_index). Array indices become '*'; a home-directory prefix inside a
    segment (keys of ~/.claude.json 'projects') becomes '~'."""
    out = []
    for name, is_index in segments:
        if is_index:
            out.append("*")
            continue
        n = nfc(name)
        if home and (n == home or n.startswith(home + "/")):
            n = "~" + n[len(home):]
        out.append(escape_segment(n))
    return "".join("/" + s for s in out)


SECRET_PLACEHOLDER = "<secret>"


def normalise_snippet(line: str, secret_spans: list[tuple[int, int]] = ()) -> str:
    """Replace secret spans (start, end) by <secret>, NFC, trim, collapse runs of white space."""
    s = line
    for start, end in sorted(secret_spans, reverse=True):
        s = s[:start] + SECRET_PLACEHOLDER + s[end:]
    s = nfc(s).strip()
    return re.sub(r"[ \t\r\n\f\v]+", " ", s)


def fingerprint(rule_id: str, path: str, anchor: str, disc: str = "", occurrence: int = 0) -> tuple[str, str]:
    """anchor: 'key:' + shape pointer | 'line:' + sha256 hex of the normalised snippet | 'unit:' | 'file:'."""
    d = disc if occurrence == 0 else f"{disc}#{occurrence}"
    obj = {"v": 1, "rule_id": rule_id, "path": nfc(path), "anchor": anchor, "discriminator": nfc(d)}
    canon = jcs(obj)
    return canon, "sha256:" + hashlib.sha256(canon.encode("utf-8")).hexdigest()


def finding_id(unit: str, fp: str) -> str:
    return "f_" + hashlib.sha256((unit + "\n" + fp).encode("utf-8")).hexdigest()[:12]


def snippet_anchor(snippet: str) -> str:
    return "line:" + hashlib.sha256(snippet.encode("utf-8")).hexdigest()


def sha256_hex(s: str) -> str:
    return "sha256:" + hashlib.sha256(s.encode("utf-8")).hexdigest()


WORKED = []


def example(title, rule, path, anchor, disc="", occurrence=0, unit="github.com/acme/app"):
    canon, fp = fingerprint(rule, path, anchor, disc, occurrence)
    WORKED.append((title, canon, fp, finding_id(unit, fp)))
    return fp


def build_examples():
    WORKED.clear()
    # 1. JSON key location (SCN-501 in .mcp.json)
    example("SCN-501 literal secret in .mcp.json env", "SCN-501", ".mcp.json",
            "key:" + shape_pointer([("mcpServers", False), ("linear", False), ("env", False), ("LINEAR_API_KEY", False)]))
    # 2. Array elements: indices become '*', discriminator separates handlers (SCN-101)
    cmd = "node .claude/hooks/check.js"
    example("SCN-101 hook handler (array indices normalised)", "SCN-101", ".claude/settings.json",
            "key:" + shape_pointer([("hooks", False), ("PreToolUse", False), ("0", True), ("hooks", False), ("0", True)]),
            disc="PreToolUse|" + sha256_hex(cmd))
    # 3. Line-based file: snippet anchor with the secret span replaced (SCN-702 in a shell profile)
    line = "alias cc='claude --dangerously-skip-permissions'   "
    example("SCN-702 alias in ~/.zshrc (line anchor, user scope)", "SCN-702", "~/.zshrc",
            snippet_anchor(normalise_snippet(line)), unit="user")
    # 4. Same rule, same key, second occurrence
    example("SCN-501 second literal secret in the same args array", "SCN-501", ".mcp.json",
            "key:" + shape_pointer([("mcpServers", False), ("linear", False), ("args", False), ("3", True)]),
            occurrence=1)
    # 5. Unit-level aggregate (SCN-704)
    example("SCN-704 unit aggregate", "SCN-704", ".", "unit:")
    return WORKED


def main() -> int:
    for title, canon, fp, fid in build_examples():
        print(title)
        print("  canonical  :", canon)
        print("  fingerprint:", fp)
        print("  finding id :", fid)
    return 0


if __name__ == "__main__":
    sys.exit(main())
