#!/usr/bin/env python3
"""Generates compile-report-baseline.json and compile-report-baseline.txt (policy-language B.12).

The report is derived from examples/policy/01-baseline.yaml (switched to enforce, user scope, macOS, all clients) and
from the built-in rule table of guard-runtime §10.2, so that it names only rules that exist (RR-42). Run with the
documentation virtual environment (needs pyyaml and jsonschema):
    python gen_compile_report.py
The script validates the JSON against ../../schemas/compile-report-v1.schema.json before writing."""
import json
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator

HERE = Path(__file__).resolve().parent
ARCH = HERE.parent.parent
POLICY = ARCH / "examples" / "policy" / "01-baseline.yaml"
SCHEMA = ARCH / "schemas" / "compile-report-v1.schema.json"

HOME = "~"
CC_FILE = f"{HOME}/.claude/settings.json"
CUR_HOOKS = f"{HOME}/.cursor/hooks.json"
CUR_CLI = f"{HOME}/.cursor/cli-config.json"
CDX_HOOKS = f"{HOME}/.codex/hooks.json"
CDX_RULES = f"{HOME}/.codex/rules/secruna.rules"
TARGETS = ["claude-code", "cursor-ide", "cursor-cli", "codex"]

GRANT = "delivered as deny with the out-of-band grant (secruna guard approve)"
ASK_CC = ("native prompt only where nativeprompt.yaml lists this client version and permission mode; otherwise "
          + GRANT)
ASK_CUR_SHELL = ("native prompt on beforeShellExecution only where nativeprompt.yaml lists this Cursor version; "
                 "otherwise, and whenever preToolUse is the first event of the call, " + GRANT)
ASK_CUR_MCP = ("native prompt on beforeMCPExecution only where nativeprompt.yaml lists this Cursor version; "
               "otherwise, and whenever preToolUse is the first event of the call, " + GRANT)
ASK_CUR_OTHER = "preToolUse does not enforce ask: " + GRANT
ASK_CUR_READ = "beforeReadFile has no ask: " + GRANT
ASK_CODEX = "no native prompt on this client and event; " + GRANT


def native(file, pointer, mapping, count):
    return {"file": file, "pointer": pointer, "mapping": mapping, "count": count}


def pc(enf, nat=None, notes=None):
    d = {"enforcement": enf}
    if nat:
        d["native"] = nat
    if notes:
        d["notes"] = notes
    return d


GUARD_MARKERS = (".secruna/", "settings.json", "settings.local.json", "hooks.json", "cli-config.json", "cli.json",
                 "config.toml", ".codex/rules", "/etc/secruna", "homebrew", "ClaudeCode", "/etc/codex")


def categorise(entry):
    """Built-in rule that a native deny entry written by guard apply belongs to (B.6 N1-N8)."""
    tool, arg = entry.split("(", 1)
    if tool in ("Bash", "Shell"):
        return "builtin/guard-commands" if "secruna" in arg else None
    if tool == "Read" and (".secruna/control/" in arg or ".secruna/state/grants/" in arg):
        return "builtin/guard-files-read-state"
    if tool in ("Edit", "Write") and any(m in arg for m in GUARD_MARKERS):
        return "builtin/guard-files-write"
    return "builtin/secrets-read"


def written_counts(after, before, pointer=("permissions", "deny")):
    """Counts the entries that guard apply added (golden file after minus before), per built-in rule."""
    def entries(p):
        d = json.loads(p.read_text(encoding="utf-8"))
        for k in pointer:
            d = d.get(k, {}) if isinstance(d, dict) else {}
        return d or []
    added = [e for e in entries(after) if e not in set(entries(before))]
    counts = {}
    for e in added:
        r = categorise(e)
        if r:
            counts[r] = counts.get(r, 0) + 1
    return counts


def codex_rule_counts(path):
    counts, text = {}, path.read_text(encoding="utf-8")
    for rid in ("guard-commands", "guard-uninstall", "unguarded-agent"):
        counts["builtin/" + rid] = text.count("blocked by rule builtin/" + rid + ".")
    return counts


def builtin_rules():
    """The built-in rules of guard-runtime §10.2 and how each compiles (Part B, B.6). Native counts are read
    from the golden files under examples/compile/, so that the report and the files agree."""
    cc = written_counts(HERE / "claude-code/user/settings.after-enforce.json", HERE / "claude-code/user/settings.before.json")
    cli = written_counts(HERE / "cursor/user/cli-config.after-enforce.json", HERE / "cursor/user/cli-config.before.json")
    cx = codex_rule_counts(HERE / "codex/user/rules/secruna.rules")
    deny_cc = lambda r: [native(CC_FILE, "/permissions/deny", "protected-path-deny", cc[r])]
    deny_cli = lambda r: [native(CUR_CLI, "/permissions/deny", "protected-path-deny", cli[r])]
    return [
        ("builtin/secrets-read", "blocked", {
            "claude-code": pc("hook+native", deny_cc("builtin/secrets-read")),
            "cursor-ide": pc("hook", notes=["the IDE has no deny list in files (cursor.md, permissions.json has no deny list)"]),
            "cursor-cli": pc("hook+native", deny_cli("builtin/secrets-read"), ["Cursor CLI patterns without ~ expansion: home paths written absolute; **/ patterns cover the workspace only"]),
            "codex": pc("hook", notes=["Codex has no path deny for built-in file tools; hook failure lets the call run (no fail-closed switch)"]),
        }),
        ("builtin/guard-files-write", "blocked", {
            "claude-code": pc("hook+native", deny_cc("builtin/guard-files-write")),
            "cursor-ide": pc("hook"),
            "cursor-cli": pc("hook+native", deny_cli("builtin/guard-files-write")),
            "codex": pc("hook", notes=["apply_patch targets are checked by the hook only"]),
        }),
        ("builtin/guard-files-read-state", "blocked", {
            "claude-code": pc("hook+native", deny_cc("builtin/guard-files-read-state")),
            "cursor-ide": pc("hook"),
            "cursor-cli": pc("hook+native", deny_cli("builtin/guard-files-read-state")),
            "codex": pc("hook"),
        }),
        ("builtin/guard-state", "blocked", {t: pc("hook", notes=["every operand is resolved by the classifier; no native equivalent (the write denies of builtin/guard-files-write cover direct writes only)"]) for t in TARGETS}),
        ("builtin/guard-commands", "blocked", {
            "claude-code": pc("hook+native", [native(CC_FILE, "/permissions/deny", "shell-prefix-deny", cc["builtin/guard-commands"])],
                              ["Bash(...) entries match the plain program name only; renamed binaries, absolute paths and wrappers are matched by the hook (argument shape)"]),
            "cursor-ide": pc("hook"),
            "cursor-cli": pc("hook+native", [native(CUR_CLI, "/permissions/deny", "shell-prefix-deny", cli["builtin/guard-commands"])]),
            "codex": pc("hook+native", [native(CDX_RULES, "prefix_rule", "exec-policy-forbidden", cx["builtin/guard-commands"])],
                        ["argv-prefix match: option reordering and renamed binaries escape the native rule; the hook covers the rest"]),
        }),
        ("builtin/guard-introspect", "ask", {
            "claude-code": pc("hook", notes=[ASK_CC]),
            "cursor-ide": pc("hook", notes=[ASK_CUR_SHELL]),
            "cursor-cli": pc("hook", notes=[ASK_CUR_SHELL]),
            "codex": pc("hook", notes=[ASK_CODEX]),
        }),
        ("builtin/guard-uninstall", "blocked", {
            "claude-code": pc("hook"), "cursor-ide": pc("hook"), "cursor-cli": pc("hook"),
            "codex": pc("hook+native", [native(CDX_RULES, "prefix_rule", "exec-policy-forbidden", cx["builtin/guard-uninstall"])]),
        }),
        ("builtin/unguarded-agent", "blocked", {
            "claude-code": pc("hook"), "cursor-ide": pc("hook"), "cursor-cli": pc("hook"),
            "codex": pc("hook+native", [native(CDX_RULES, "prefix_rule", "exec-policy-forbidden", cx["builtin/unguarded-agent"])]),
        }),
        ("builtin/secrets-in-args", "ask", {
            "claude-code": pc("hook", notes=[ASK_CC]),
            "cursor-ide": pc("hook", notes=[ASK_CUR_SHELL]),
            "cursor-cli": pc("hook", notes=[ASK_CUR_SHELL]),
            "codex": pc("hook", notes=[ASK_CODEX]),
        }),
        ("builtin/policy-stale", "blocked", {t: pc("hook", notes=["active only on an enrolled device whose membership sets policy.max_age_hours; not active here"]) for t in TARGETS}),
    ]


def rule_rows(policy):
    rows = []
    for r in policy.get("rules", []):
        rid, dec = "user/" + r["id"], r["then"] if isinstance(r["then"], str) else next(iter(r["then"]))
        if dec == "blocked":
            per = {t: pc("hook", notes=["needs shell classification and path scopes; no native equivalent"]) for t in TARGETS}
        else:
            per = {"claude-code": pc("hook", notes=[ASK_CC]), "cursor-ide": pc("hook", notes=[ASK_CUR_SHELL]),
                   "cursor-cli": pc("hook", notes=[ASK_CUR_SHELL]), "codex": pc("hook", notes=[ASK_CODEX])}
        rows.append((rid, "user", "rule", dec, per))
    d = policy["defaults"]
    defaults = [("shell.publish", d["shell"]["publish"], "shell"), ("shell.outbound", d["shell"]["outbound"], "shell"),
                ("shell.unknown", d["shell"]["unknown"], "shell"),
                ("file_read.elsewhere", d["file_read"]["elsewhere"], "read"),
                ("file_write.elsewhere", d["file_write"]["elsewhere"], "write"),
                ("net_fetch", d["net_fetch"], "fetch"), ("mcp.unlisted", policy["mcp"]["unlisted"], "mcp")]
    for key, dec, kind in defaults:
        if dec == "auto":
            continue
        if dec == "blocked":
            per = {t: pc("hook") for t in TARGETS}
        elif kind == "shell":
            per = {"claude-code": pc("hook", notes=[ASK_CC]), "cursor-ide": pc("hook", notes=[ASK_CUR_SHELL]),
                   "cursor-cli": pc("hook", notes=[ASK_CUR_SHELL]), "codex": pc("hook", notes=[ASK_CODEX])}
            if key == "shell.publish":
                per["codex"]["notes"].append("Guard does not generate exec-policy prompt rules (policy-language.md B.6 N25)")
        elif kind == "read":
            per = {"claude-code": pc("hook", notes=[ASK_CC]), "cursor-ide": pc("hook", notes=[ASK_CUR_READ]),
                   "cursor-cli": pc("hook", notes=[ASK_CUR_READ]),
                   "codex": pc("not enforceable", notes=["Codex reads files through shell commands only; a shell read outside the workspace is decided as shell.read (auto)"])}
        elif kind == "write":
            per = {"claude-code": pc("hook", notes=[ASK_CC]), "cursor-ide": pc("hook", notes=[ASK_CUR_OTHER]),
                   "cursor-cli": pc("hook", notes=[ASK_CUR_OTHER]), "codex": pc("hook", notes=[ASK_CODEX])}
        elif kind == "fetch":
            per = {"claude-code": pc("hook", notes=[ASK_CC]), "cursor-ide": pc("hook", notes=[ASK_CUR_OTHER]),
                   "cursor-cli": pc("hook", notes=[ASK_CUR_OTHER]),
                   "codex": pc("not enforceable", notes=["hosted web search is not covered by Codex hooks (codex.md, events and matcher support)"])}
        else:
            per = {"claude-code": pc("hook", notes=[ASK_CC]), "cursor-ide": pc("hook", notes=[ASK_CUR_MCP]),
                   "cursor-cli": pc("hook", notes=[ASK_CUR_MCP]),
                   "codex": pc("hook", notes=[ASK_CODEX, "no native allowlist: mcp.unlisted is ask, not blocked"])}
        rows.append(("default/" + key, "user", "default", dec, per))
    return rows


def build():
    policy = yaml.safe_load(POLICY.read_text(encoding="utf-8"))
    rules = [{"rule_id": rid, "layer": "builtin", "source": "rule", "decision": dec, "per_client": per}
             for rid, dec, per in builtin_rules()]
    rules += [{"rule_id": rid, "layer": layer, "source": src, "decision": dec, "per_client": per}
              for rid, layer, src, dec, per in rule_rows(policy)]
    summary = {t: {"hook": 0, "native": 0, "hook+native": 0, "not enforceable": 0} for t in TARGETS}
    for r in rules:
        for t in TARGETS:
            summary[t][r["per_client"][t]["enforcement"]] += 1
    report = {
        "schema": "secruna.compile-report/v1",
        "generated_at": "2026-11-22T14:30:57.904Z",
        "secruna_version": "0.1.0",
        "policy": {"name": policy["name"],
                   "policy_hash": "sha256:549f8def59b521b9e6fc26f4df34ad79003dfa75051c65e5c9fb998737c3ae81",
                   "mode": "enforce", "layers": ["builtin", "user"]},
        "host": {"os": "darwin", "home": HOME, "binary": "/opt/homebrew/bin/secruna", "state_home": f"{HOME}/.secruna"},
        "targets": [
            {"client": "claude-code", "surface": "any", "version": "2.1.327", "scope": "user", "fail_closed": True, "files": [CC_FILE]},
            {"client": "cursor", "surface": "ide", "version": "3.21.18", "scope": "user", "fail_closed": True, "files": [CUR_HOOKS]},
            {"client": "cursor", "surface": "cli", "version": "2026.11.12-a41c09e", "scope": "user", "fail_closed": True, "files": [CUR_HOOKS, CUR_CLI]},
            {"client": "codex", "surface": "any", "version": "0.171.0", "scope": "user", "fail_closed": False, "files": [CDX_HOOKS, CDX_RULES]},
        ],
        "rules": rules,
        "locks": [
            {"lock": "bypass_mode", "requested": False,
             "notes": ["codex: when requested at system scope, written as allowed_sandbox_modes and [allowed_permission_profiles]; not verified on this client version"]},
            {"lock": "managed_hooks_only", "requested": False},
            {"lock": "mcp_allowlist", "requested": False, "notes": ["mcp.unlisted is ask"]},
        ],
        "conflicts": [],
        "summary": summary,
        "warnings": [
            "codex: hook failures, crashes and timeouts let the call run; no fail-closed switch exists",
            "codex: user-scope hooks are inert until trusted in /hooks (status: trust_pending)",
            "cursor: ask is delivered by the out-of-band grant on every event until nativeprompt.yaml lists this Cursor version",
            "claude-code: ask uses the native prompt only where nativeprompt.yaml lists this version and permission mode",
        ],
    }
    return report


def text(report):
    col = {"claude-code": "Claude Code", "cursor-ide": "Cursor IDE", "cursor-cli": "Cursor CLI", "codex": "Codex"}
    out = [f"Compile report — policy {report['policy']['name']} ({report['policy']['policy_hash'][:19]}…), mode "
           f"{report['policy']['mode']}, macOS, scope user", "",
           "rule".ljust(41) + "".join(col[t].ljust(15) for t in TARGETS).rstrip(), "-" * 102]
    for r in report["rules"]:
        out.append(r["rule_id"].ljust(41) + "".join(r["per_client"][t]["enforcement"].ljust(15) for t in TARGETS).rstrip())
    out += ["", "Notes:"]
    for r in report["rules"]:
        for t in TARGETS:
            for n in r["per_client"][t].get("notes", []):
                out.append(f"  {t.ljust(12)} {r['rule_id']}: {n}")
    out += ["", "Native settings written:"]
    totals = {}
    for r in report["rules"]:
        for t in TARGETS:
            for n in r["per_client"][t].get("native", []):
                totals.setdefault(n["file"], 0)
                totals[n["file"]] += n["count"]
    for f, c in totals.items():
        what = f"{c} prefix_rule (forbidden)" if f.endswith(".rules") else f"permissions.deny +{c} entries"
        out.append(f"  {f.ljust(43)} {what}")
    out += ["", "Warnings:"] + [f"  {w}" for w in report["warnings"]]
    return "\n".join(out) + "\n"


def main():
    report = build()
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    errs = list(Draft202012Validator(schema).iter_errors(report))
    assert not errs, errs[0].message
    (HERE / "compile-report-baseline.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (HERE / "compile-report-baseline.txt").write_text(text(report), encoding="utf-8")
    print(f"written: {len(report['rules'])} rules; schema valid")


if __name__ == "__main__":
    main()
