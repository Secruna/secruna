#!/usr/bin/env python3
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
"""Repository driver for the Secruna pkg/mcpid reference (launch_id sl1, surface_hash ss1, tool_hash st1).

Neither the algorithm nor the vector list is duplicated here: both are loaded, and the module-level
code executed, from the one normative reference, docs/examples/mcpid/mcpid_ref.py (scan-engine
section 8). It writes two files, and the Go tests of pkg/mcpid compare LaunchID with both:

vectors.json  the vectors of section 9 of the reference. The reference masks the paths of its
              synthetic home as "~"; RESTORED holds the values that the masked inputs stand for.
random.json   entries drawn by random_vectors from a fixed seed, so that the two implementations
              are also compared on inputs that nobody chose.

The files follow the fixture rules (testdata/README.md): the synthetic home is /home/alice, and the
GitHub tokens are written as the {{secret:github_token:1}} and {{secret:github_token:2}} templates and
expanded only when the identity is computed. Two other synthetic secret-shaped values, the
"--api-key" arguments of the reference, are not templated: vectors.json holds them literally.

Usage (from the repository root):
    python3 tools/gen/mcpid_ref.py                 # write both files to testdata/conformance/mcpid
    python3 tools/gen/mcpid_ref.py --check         # recompute and compare with the committed files
    python3 tools/gen/mcpid_ref.py --check FILE    # compare FILE with vectors.json (negative control)
"""
from __future__ import annotations

import importlib.util
import json
import random
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REFERENCE = ROOT / "docs" / "examples" / "mcpid" / "mcpid_ref.py"
VECTORS_FILE = ROOT / "testdata" / "conformance" / "mcpid" / "vectors.json"
RANDOM_FILE = ROOT / "testdata" / "conformance" / "mcpid" / "random.json"


def load_reference(path: Path):
    sys.dont_write_bytecode = True  # no __pycache__ next to the architecture document
    spec = importlib.util.spec_from_file_location("mcpid_ref_algorithm", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    for name in ("launch_id", "surface", "LAUNCH_VECTORS", "SURFACE_VECTORS"):
        if not hasattr(module, name):
            sys.exit(f"{path} does not define {name}")
    return module


_REFERENCE = load_reference(REFERENCE)
launch_id = _REFERENCE.launch_id
surface = _REFERENCE.surface
ALGORITHM_VERSIONS = {"launch_id": "sl1", "surface_hash": "ss1", "tool_hash": "st1"}


# ---------------------------------------------------------------------------------------------
# Vectors (section 9 of the reference, with the masked values restored).
# ---------------------------------------------------------------------------------------------

MASK = "~"
CTX_MAC = {"home": "/home/alice", "workspace": "/home/alice/src/app"}

# The input values that the reference masks: (vector id, path in the input) to value.
RESTORED = {
    ("docker-volume", ("args", 4)): "/home/alice/src/app:/workspace:ro",
    ("docker-volume", ("args", 6)): "/home/alice/.config/mcp.env",
    ("repo-local-node-abs", ("args", 0)): "/home/alice/src/app/tools/mcp/server.js",
    ("home-binary", ("command",)): "/home/alice/bin/company-mcp-server",
}

# Fixture templates (testdata/README.md): the file holds the template, the computation the value.
SECRET_TEMPLATES = {"{{secret:github_token:1}}": "gh" + "p_" + "0123456789abcdefghij" + "ABCDEFGHIJKLMNOP",
                    "{{secret:github_token:2}}": "gh" + "p_" + "Z" * 36}


def map_strings(value, f, path=()):
    """value with f(string, path) in the place of every string."""
    if isinstance(value, str):
        return f(value, path)
    if isinstance(value, list):
        return [map_strings(v, f, path + (i,)) for i, v in enumerate(value)]
    if isinstance(value, dict):
        return {k: map_strings(v, f, path + (k,)) for k, v in value.items()}
    return value


def expand_secrets(value):
    def expand(s, _path):
        for template, secret in SECRET_TEMPLATES.items():
            s = s.replace(template, secret)
        return s
    return map_strings(value, expand)


def template_secrets(value):
    def template(s, _path):
        for name, secret in SECRET_TEMPLATES.items():
            s = s.replace(secret, name)
        return s
    return map_strings(value, template)


def restore(vid: str, path: tuple, value: str) -> str:
    """The value of a reference input: a masked value is replaced, and RESTORED must name exactly those."""
    masked = value == MASK
    if masked != ((vid, path) in RESTORED):
        sys.exit(f"{vid}: input {path} is {'masked without' if masked else 'not masked but has'} an entry in RESTORED")
    return RESTORED[vid, path] if masked else value


def launch_vectors():
    """The launch_id vectors of the reference with restored paths and templated tokens."""
    known = {vid for vid, _, _, _ in _REFERENCE.LAUNCH_VECTORS}
    for vid, _ in RESTORED:
        if vid not in known:
            sys.exit(f"{vid}: in RESTORED but not a vector of the reference")
    for vid, note, ctx, entry in _REFERENCE.LAUNCH_VECTORS:
        if MASK in ctx.values():
            ctx = CTX_MAC
        entry = map_strings(entry, lambda s, path, vid=vid: restore(vid, path, s))
        yield vid, note, ctx, template_secrets(entry)


# ---------------------------------------------------------------------------------------------
# Random entries. Only random.Random.random() is used: its sequence for a seed is the same in every
# Python version, which is not promised for choice, sample or shuffle.
# ---------------------------------------------------------------------------------------------

RANDOM_SEED = 20261
RANDOM_COUNT = 400
# Every credential value of a random entry is a token template or this word, so that a credential
# which the reference keeps in a canonical form is recognised.
CREDENTIAL = "s3cretpw"
CREDENTIAL_RE = re.compile(r"gh[pousr]_[a-z0-9]{20,}|" + CREDENTIAL, re.I)

CONTEXTS = [CTX_MAC, {"home": "/home/runner", "workspace": "/home/runner/work/app/app"},
            {"home": "C:\\Users\\dev", "workspace": "C:\\Users\\dev\\src\\app"}, {"home": "/home/alice", "workspace": ""}]
NPM = ["@acme/docs-mcp", "docs-mcp", "Docs-MCP", "@acme/docs-mcp@1.4.2", "docs-mcp@v1.4.2", "docs-mcp@=1.4.2-rc.1", "docs-mcp@latest",
       "docs-mcp@^1.4.0", "docs-mcp@1.x", "acme/docs-mcp", "github:acme/docs-mcp#" + "a1" * 20, "git+https://example.com/a.git#main",
       "https://example.com/a.tgz", "./tools/docs-mcp", "file:../docs-mcp"]
PYPI = ["acme-mcp", "Acme_MCP.server", "acme-mcp@1.2.3", "acme-mcp@latest", "acme-mcp==1.2.3", "acme-mcp===1.2.3", "acme-mcp == 1.2.*",
        "acme-mcp>=1,<2", "acme-mcp[Postgres,cli_x]==3.1.0", "acme-mcp[]", "git+https://example.com/a.git@" + "b2" * 20,
        "git+https://example.com/a.git"]
NUGET = ["Acme.Mcp.Server", "Acme.Mcp.Server@1.2.0", "acme.mcp@1.2.0-beta.1", "Acme.Mcp@1.*"]
OCI = ["mcp/postgres", "postgres", "postgres:16", "ghcr.io/acme/mcp:1.2", "GHCR.io/acme/mcp@sha256:" + "a" * 64, "localhost/mcp",
       "registry.example.com:5000/mcp", "mcp/postgres@sha256:" + "B" * 64, "mcp@sha256:short"]
# Command, leading arguments, package specs, options before the package.
LAUNCHERS = [
    ("npx", [], NPM, ["-y", "--yes", "-p", "--package=@acme/tools@2.0.0", "-c", "--registry", "--cache=/tmp/c", "--no-install", "-w"]),
    ("npm", ["exec"], NPM, ["-y", "--package", "--userconfig", "--silent"]),
    ("pnpm", ["dlx"], NPM, ["--package", "--silent", "--reporter=silent", "--reporter=json"]),
    ("yarn", ["dlx"], NPM, ["-q", "-p", "--package"]),
    ("bunx", [], NPM, ["--bun", "-p", "--cwd", "--env-file=~/.env"]),
    ("bun", ["x"], NPM, ["--silent", "--verbose"]),
    ("uvx", [], PYPI, ["--from", "--from=acme-mcp==1.2.3", "--with", "-p", "--python=3.12", "--index-url", "--offline", "--refresh"]),
    ("uv", ["tool", "run"], PYPI, ["--from", "-q", "--with-editable"]),
    ("pipx", ["run"], PYPI, ["--spec", "--spec=acme-mcp[cli]", "--python", "--no-cache", "--pip-args"]),
    ("dnx", [], NUGET, ["-y", "--source", "--framework=net10.0", "--prerelease", "-v"]),
    ("dotnet", ["tool", "exec"], NUGET, ["--yes", "--configfile"]),
    ("docker", ["run"], OCI, ["-i", "-it", "--rm", "-dP", "--privileged", "-e", "--env=A=b", "-eTOKEN=" + CREDENTIAL, "-v", "--volume=~/data:/data",
                              "--mount", "--env-file", "-w", "--network=host", "--user", "-p8080:80"]),
    ("podman", ["container", "run"], OCI, ["-i", "--rm", "-e", "-v", "--mount=type=bind,source=./data,target=/data", "--read-only"]),
]
PLAIN = ["node", "python3", "sh", "cmd", "/usr/local/bin/server", "/home/alice/bin/server", "/home/alice/.local/bin/uvx", "./bin/../server",
         "~/bin/server", "${workspaceFolder}/bin/server", "C:\\Program Files\\nodejs\\node.EXE", "D:\\Tools\\Server.cmd", "npm", "docker", "$HOME/go/bin/server"]
ARGS = ["--stdio", "serve", "--port=8080", "--", "-", "", "--token", "--api-key=" + CREDENTIAL, "PASSWORD=" + CREDENTIAL, "--Client-Secret", "${TOKEN}", "$TOKEN",
        "${env:DOCS_URL}", "%APPDATA%\\mcp", "%USERPROFILE%\\mcp", "~", "~/mcp.json", "$HOMEDIR/x", "${userHome}/x", "${workspaceFolderBasename}",
        "a${/}b", "/home/alice/src/app/x/../y", "/home/alice/src/application", "/home/runner/work/app/app", "c:\\users\\dev\\x",
        "C:\\Users\\dev\\src\\app\\.\\x", "../../x", "./", "//srv//share/", "\\\\srv\\share", f"postgresql://app:{CREDENTIAL}@db.example.com/app",
        "https://user:${PW}@example.com", "type=bind,src=/home/alice/x,dst=/x", "caf\u00e9", "{{secret:github_token:1}}",
        "--token={{secret:github_token:2}}", "GITHUB_TOKEN={{secret:github_token:1}}"]
NAMES = ["DEBUG", "API_URL", "a", "Z", "\u00e9", "\u00c9", "authorization", "Authorization", "X-Team", "x-team", "DEBUG"]
SCHEMES = ["https", "HTTPS", "http", "wss", "ws", "custom+x"]
HOSTS = ["mcp.example.com", "MCP.Example.com.", f"user:{CREDENTIAL}@mcp.example.com", "b\u00fccher.example", "[::1]", "127.0.0.1", "${env:MCP_HOST}", "localhost"]
PORTS = ["", "", ":443", ":80", ":08080", ":", ":x"]
PATHS = ["", "/", "/mcp", "/mcp/", "/a/./b/../mcp%7e/", "/../a//b", "/%2f%C3%a9", "/${TENANT}/mcp", "/caf\u00e9"]
QUERIES = ["", "?", "?b=2&a=1&a=0", f"?api_key={CREDENTIAL}&region=eu", f"?X-Token={CREDENTIAL}&&k", f"?sig={CREDENTIAL}&%7eq=%2F", "?q={{secret:github_token:1}}&z", f"?key={CREDENTIAL}#frag", "#frag"]
NOISE = ["-", "/", "\\", "@", "=", ":", ".", "..", "$", "{", "}", "%", "~", "#", "?", "&", " ", "\n", "\t", "\u001c", "\u0085", "\u00a0", "\u200b", "\u00df", "0", "A"]


def random_vectors(seed: int, count: int) -> list[dict]:
    """count launch_id vectors. Every entry is one that LaunchID accepts: it has a known transport, a
    command or a URL, and only text that is its own NFC form."""
    rng = random.Random(seed)

    def chance(p):
        return rng.random() < p

    def pick(seq):
        return seq[int(rng.random() * len(seq))]

    def some(seq, most):
        return [noisy(pick(seq)) for _ in range(int(rng.random() * (most + 1)))]

    def noisy(s):
        if chance(0.9) or "{{secret:" in s or CREDENTIAL in s:
            return s
        at = int(rng.random() * (len(s) + 1))
        return s[:at] + pick(NOISE) + s[at:]

    def stdio():
        if chance(0.25):
            command, args = noisy(pick(PLAIN)), some(ARGS, 5)
        else:
            command, lead, specs, options = pick(LAUNCHERS)
            args = lead + some(options, 3) + [noisy(pick(specs))] + some(options, 1) + some(ARGS, 4)
            command = pick(["", "", "", "/usr/bin/", "/opt/acme/", "C:\\Windows\\"]) + command + pick(["", "", "", ".cmd", ".EXE"])
        if chance(0.1):
            command, args = "cmd", [pick(["/c", "/C"]), command] + args
        entry = {"transport": pick(["stdio", "local", ""]), "command": command, "args": args, "env_keys": some(NAMES, 4)}
        if chance(0.2):
            entry["cwd"] = noisy(pick(["${workspaceFolder}", "/home/alice/x/", ".", "C:\\Users\\dev"]))
        return entry

    def remote():
        url = pick(SCHEMES) + "://" + noisy(pick(HOSTS)) + pick(PORTS) + noisy(pick(PATHS)) + pick(QUERIES)
        return {"transport": pick(["http", "streamable-http", "streamableHTTP", "sse", "SSE", "ws", "websocket", ""]),
                "url": url, "header_keys": some(NAMES, 4)}

    out = []
    while len(out) < count:
        ctx, entry = pick(CONTEXTS), stdio() if chance(0.75) else remote()
        try:
            r = launch_id(expand_secrets(entry), ctx)
        except IndexError:
            continue  # the reference has no result for a scope without a name, "-p @acme server"
        if CREDENTIAL_RE.search(r["canonical"]):
            continue  # LaunchID redacts credentials that the reference keeps (pkg/mcpid/doc.go)
        out.append({"id": f"random-{len(out):03d}", "context": ctx, "input": entry,
                    "canonical": r["canonical"], "launch_id": r["launch_id"], "pinned": r["pinned"]})
    return out


def render_vectors() -> str:
    out = {"schema_note": "Secruna pkg/mcpid test vectors; generated by mcpid_ref.py; see scan-engine.md section 9",
           "algorithm_versions": ALGORITHM_VERSIONS, "launch_id": [], "surface": []}
    for vid, note, ctx, entry in launch_vectors():
        r = launch_id(expand_secrets(entry), ctx)
        out["launch_id"].append({"id": vid, "note": note, "context": ctx, "input": entry,
                                 "canonical": r["canonical"], "launch_id": r["launch_id"], "pinned": r["pinned"]})
    for vid, note, si, instr, tools in _REFERENCE.SURFACE_VECTORS:
        r = surface(si, instr, tools)
        out["surface"].append({"id": vid, "note": note, "server_info": si, "instructions": instr, "tools": tools,
                               "canonical": r["canonical"], "surface_hash": r["surface_hash"], "tool_hashes": r["tool_hashes"]})
    return json.dumps(out, ensure_ascii=False, indent=2) + "\n"


def render_random() -> str:
    """One vector per line; escaped to ASCII, because the inputs hold invisible characters."""
    note = f"Secruna pkg/mcpid random vectors; generated by mcpid_ref.py from seed {RANDOM_SEED}"
    lines = ",\n".join(json.dumps(v) for v in random_vectors(RANDOM_SEED, RANDOM_COUNT))
    return (f'{{"schema_note": {json.dumps(note)},\n"algorithm_versions": {json.dumps(ALGORITHM_VERSIONS)},\n'
            f'"launch_id": [\n{lines}\n]}}\n')


def main(args: list[str]) -> int:
    check = "--check" in args
    rest = [a for a in args if a != "--check"]
    if len(rest) > 1 or (rest and not check):
        print("usage: mcpid_ref.py [--check [FILE]]", file=sys.stderr)
        return 2
    if rest:
        targets = [("vectors.json", Path(rest[0]), render_vectors())]
    else:
        targets = [("vectors.json", VECTORS_FILE, render_vectors()), ("random.json", RANDOM_FILE, render_random())]
    status = 0
    for name, target, text in targets:
        if not check:
            target.write_text(text, encoding="utf-8")
            print(f"wrote {target}")
        elif target.read_text(encoding="utf-8") != text:
            print(f"{name} differs from the reference computation", file=sys.stderr)
            status = 1
        else:
            data = json.loads(text)
            print(f"{name} matches ({len(data['launch_id'])} launch_id, {len(data.get('surface', []))} surface vectors)")
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
