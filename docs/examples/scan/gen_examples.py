#!/usr/bin/env python3
"""Generate the Scan examples under docs/examples/scan/ from one fixture description.

Outputs: scan-result.json (secruna.scan/v1), scan-result.sarif (SARIF 2.1.0), secruna.lock (secruna.lock/v1),
baseline.json (secruna.baseline/v1), feed.dsse.json (DSSE envelope of secruna.feed/v1), feed.json (the payload,
readable), test-keyset.json (secruna.keyset/v1 with the TEST feed key) and upload-request.json (the --upload
body). Fingerprints and identities are computed with fingerprint_ref.py and ../mcpid/mcpid_ref.py, so the
examples are consistent with the normative algorithms. Requires the 'cryptography' package for Ed25519 (DSSE).

    python3 gen_examples.py
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "mcpid"))
import fingerprint_ref as fpr  # noqa: E402
import mcpid_ref as mid  # noqa: E402

UNIT = "github.com/acme/app"
CTX = {"home": "/home/runner", "workspace": "/home/runner/work/app/app"}
SEV_ORDER = ["info", "low", "medium", "high", "critical"]
ASI_NAMES = {
    "ASI01": "Agent Goal Hijack", "ASI02": "Tool Misuse", "ASI03": "Identity & Privilege Abuse",
    "ASI04": "Agentic Supply Chain Vulnerabilities", "ASI05": "Unexpected Code Execution",
    "ASI06": "Memory & Context Poisoning", "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures", "ASI09": "Human-Agent Trust Exploitation", "ASI10": "Rogue Agents",
}
# ASI coverage of the v0.1 catalogue (scan-rules-catalogue section 1.2).
ASI_RULES = {
    "ASI01": ["SCN-601", "SCN-602", "SCN-604", "SCN-703"],
    "ASI02": ["SCN-104", "SCN-105", "SCN-108", "SCN-202", "SCN-301", "SCN-302", "SCN-401", "SCN-402", "SCN-404", "SCN-506", "SCN-509", "SCN-605", "SCN-702"],
    "ASI03": ["SCN-102", "SCN-106", "SCN-403", "SCN-501", "SCN-507", "SCN-508", "SCN-601", "SCN-603", "SCN-607", "SCN-608", "SCN-609", "SCN-706"],
    "ASI04": ["SCN-103", "SCN-109", "SCN-502", "SCN-503", "SCN-504", "SCN-507", "SCN-606", "SCN-704", "SCN-707"],
    "ASI05": ["SCN-101", "SCN-102", "SCN-103", "SCN-107", "SCN-108", "SCN-201", "SCN-203", "SCN-303", "SCN-304", "SCN-403", "SCN-505", "SCN-508", "SCN-602", "SCN-701"],
    "ASI06": ["SCN-703"],
    "ASI07": [], "ASI08": [], "ASI09": ["SCN-104", "SCN-401", "SCN-705"], "ASI10": [],
}


def sha(s: str) -> str:
    return "sha256:" + hashlib.sha256(s.encode("utf-8")).hexdigest()


def ptr(*segs):
    return fpr.shape_pointer([(s, isinstance(s, int)) for s in [str(x) if not isinstance(x, int) else x for x in segs]])


def key_ptr(*segs):
    """Exact JSON pointer for location.key (indices kept)."""
    return "".join("/" + fpr.escape_segment(str(s)) for s in segs)


def shape(*segs):
    out = []
    for s in segs:
        out.append(("*", True) if isinstance(s, int) else (str(s), False))
    return fpr.shape_pointer([(n, i) for n, i in out])


# ---------------------------------------------------------------------------------------------
# Fixture: MCP servers of the example repository.
# ---------------------------------------------------------------------------------------------

SERVERS = [
    {"name": "docs", "client": "claude-code", "scope": "project", "config_path": ".mcp.json",
     "entry": {"transport": "stdio", "command": "npx", "args": ["-y", "@acme/docs-mcp"], "env_keys": []},
     "line": 4, "package": {"manager": "npm", "name": "@acme/docs-mcp", "version": None, "pinned": False}},
    {"name": "linear", "client": "claude-code", "scope": "project", "config_path": ".mcp.json",
     "entry": {"transport": "stdio", "command": "npx", "args": ["-y", "@acme/linear-mcp@0.9.1"], "env_keys": ["LINEAR_API_KEY"]},
     "line": 8, "package": {"manager": "npm", "name": "@acme/linear-mcp", "version": "0.9.1", "pinned": True}},
    {"name": "github", "client": "claude-code", "scope": "project", "config_path": ".mcp.json",
     "entry": {"transport": "http", "url": "https://api.githubcopilot.com/mcp/", "header_keys": ["Authorization"]},
     "line": 13},
]
for s in SERVERS:
    r = mid.launch_id(s["entry"], CTX)
    s["launch_id"], s["pinned"], s["canonical"] = r["launch_id"], r["pinned"], r["canonical"]
    # entry_sha256 = SHA-256 over JCS of {name, launch: <launch_id canonical object>} (secret-free by construction).
    s["entry_sha256"] = sha(mid.jcs({"name": s["name"], "launch": json.loads(s["canonical"])}))


def mcp_record(s):
    rec = {"name": s["name"], "client": s["client"], "scope": s["scope"], "unit": UNIT, "config_path": s["config_path"],
           "key": key_ptr("mcpServers", s["name"]), "transport": mid.TRANSPORTS[s["entry"]["transport"]],
           "launch_id": s["launch_id"], "pinned": s["pinned"], "entry_sha256": s["entry_sha256"],
           "env_keys": sorted(s["entry"].get("env_keys", [])), "header_keys": sorted(k.lower() for k in s["entry"].get("header_keys", [])),
           "also_read_by": ["copilot"], "repo_local": False, "enabled": None}
    if rec["transport"] == "stdio":
        rec["command"] = "npx"
        rec["package"] = dict(s["package"], coordinate=json.loads(s["canonical"])["pkg"])
    else:
        rec["url_host"] = "api.githubcopilot.com"
        rec["url_scheme"] = "https"
    return rec


# ---------------------------------------------------------------------------------------------
# Findings.
# ---------------------------------------------------------------------------------------------

def make_finding(rule_id, title, target, asi, path, line, key, anchor, disc, severity, confidence, evidence, message,
                 remediation, references, scope="project", git_tracked=True, client=None, key_format="json_pointer",
                 end_line=None, modifiers=None, related=None):
    canon, fp = fpr.fingerprint(rule_id, path, anchor, disc)
    f = {"id": fpr.finding_id(UNIT, fp), "rule_id": rule_id, "rule_version": 1, "severity": severity,
         "confidence": confidence, "title": title, "message": message, "target": target, "asi": asi, "unit": UNIT,
         "location": {"path": path, "start_line": line, "end_line": end_line or line, "key": key, "key_format": key_format},
         "scope": scope, "git_tracked": git_tracked, "evidence": dict(evidence), "remediation": remediation,
         "references": references, "fingerprint": fp}
    if client:
        f["client"] = client
    if modifiers:
        f["evidence"]["severity_modifiers"] = modifiers
    if related:
        f["related"] = related
    return f


WF = ".github/workflows/claude-review.yml"
F602 = make_finding(
    "SCN-602", "Untrusted pull-request code checked out before the agent runs", "gha", ["ASI01", "ASI05"],
    WF, 21, "/jobs/review/steps/1/with/ref", "key:" + shape("jobs", "review", "steps", 1, "with", "ref"), "review|anthropics/claude-code-action@v1",
    "critical", "high",
    {"workflow": WF, "job": "review", "trigger": "pull_request_target", "checkout_kind": "actions_checkout",
     "checkout_ref_expression": "${{ github.event.pull_request.head.sha }}", "checkout_path": None,
     "checkout_refuses_fork": False, "agent": "anthropics/claude-code-action@v1"},
    "Job \"review\" of .github/workflows/claude-review.yml checks out pull-request code (${{ github.event.pull_request.head.sha }}) at the workspace root on pull_request_target before the agent step anthropics/claude-code-action@v1.",
    "Check out the base ref at the workspace root. If the agent needs the pull request's files, check the head out into a subdirectory and pass it as an additional directory.",
    ["https://www.microsoft.com/en-us/security/blog/2026/06/05/securing-ci-cd-in-agentic-world-claude-code-github-action-case/",
     "https://github.com/anthropics/claude-code-action/blob/main/docs/security.md"], client="github-actions")
F601 = make_finding(
    "SCN-601", "Agent runs on an untrusted trigger with secrets or a write token", "gha", ["ASI01", "ASI03"],
    WF, 27, "/jobs/review/steps/2", "key:" + shape("jobs", "review", "steps", 2), "review|anthropics/claude-code-action@v1",
    "critical", "high",
    {"workflow": WF, "job": "review", "trigger": ["pull_request_target"], "agent": "anthropics/claude-code-action@v1",
     "permissions": {"contents": "write", "pull-requests": "write"}, "secrets_referenced": ["ANTHROPIC_API_KEY", "DEPLOY_TOKEN"],
     "gate": "action_default", "id_token_write": False},
    "Job \"review\" runs anthropics/claude-code-action@v1 on pull_request_target with contents: write, pull-requests: write and secret DEPLOY_TOKEN.",
    "Do not give an agent that reads issue, comment or pull-request text a write token or secrets. Split the workflow: a read-only agent job produces output; a separate job with write permissions acts on validated output.",
    ["https://www.microsoft.com/en-us/security/blog/2026/06/05/securing-ci-cd-in-agentic-world-claude-code-github-action-case/"],
    client="github-actions",
    modifiers=[{"modifier": "case:gate-present", "from": "critical", "to": "high", "note": "The action checks the actor's write access by default."},
               {"modifier": "combined_with:SCN-602", "from": "high", "to": "critical", "note": "Untrusted code is checked out before the agent in the same job."}],
    related=[{"rule_id": "SCN-602", "fingerprint": F602["fingerprint"], "relation": "combined_with"}])
F602["related"] = [{"rule_id": "SCN-601", "fingerprint": F601["fingerprint"], "relation": "combined_with"}]

F501 = make_finding(
    "SCN-501", "Hard-coded secret in MCP server configuration", "mcp", ["ASI03"],
    ".mcp.json", 11, "/mcpServers/linear/env/LINEAR_API_KEY", "key:" + shape("mcpServers", "linear", "env", "LINEAR_API_KEY"), "",
    "critical", "high",
    {"server": "linear", "client": "claude-code", "field": "env.LINEAR_API_KEY", "git_tracked": True,
     "secret": {"pattern": "password_pair", "prefix4": "lin_", "length": 48, "sha256_8": "a41f09c2"}},
    "MCP server \"linear\" (claude-code) has a literal credential in env.LINEAR_API_KEY: looks like password_pair (lin_…, 48 characters).",
    "Rotate this credential now if the file has ever been committed or shared. Replace the literal with an environment reference (${VAR}, ${env:VAR}) or a credential helper, and keep the value in the operating system's credential store or a secrets manager.",
    ["https://blog.gitguardian.com/ai-coding-agents-credential-security"], client="claude-code",
    modifiers=[{"modifier": "case:tracked", "from": "high", "to": "critical", "note": "The file is tracked by git."}])

HOOK_CMD = "node .claude/hooks/check.js"
F101 = make_finding(
    "SCN-101", "Repository-committed Claude Code hooks", "claude-code", ["ASI05"],
    ".claude/settings.json", 14, "/hooks/PreToolUse/0/hooks/0", "key:" + shape("hooks", "PreToolUse", 0, "hooks", 0),
    "PreToolUse|" + sha(HOOK_CMD), "high", "high",
    {"event": "PreToolUse", "matcher": "Bash", "handler_type": "command", "command_redacted": HOOK_CMD,
     "command_sha256": sha(HOOK_CMD), "runs_tracked_script": True, "dangerous_patterns": [], "git_tracked": True,
     "also_read_by": ["cursor", "copilot"]},
    "Claude Code PreToolUse hook (matcher Bash) runs \"node .claude/hooks/check.js\" on every developer's machine; Cursor and the Copilot runtime also read this file.",
    "This repository runs commands on every developer's machine through Claude Code hooks. Review each handler, keep only hooks that run a tracked script from this repository, and require code-owner review for .claude/.",
    ["https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536"],
    client="claude-code",
    )

F502 = make_finding(
    "SCN-502", "MCP server not pinned to a version", "mcp", ["ASI04"],
    ".mcp.json", 5, "/mcpServers/docs/args/1", "key:" + shape("mcpServers", "docs", "args", 1), "docs",
    "high", "high",
    {"server": "docs", "runner": "npx", "package": "@acme/docs-mcp", "version_spec": None, "auto_yes": True, "launch_id": SERVERS[0]["launch_id"]},
    "MCP server \"docs\" runs npx -y @acme/docs-mcp without a version: the registry decides what runs at the next start.",
    "Pin the server to an exact version (package@1.2.3) or image digest (image@sha256:…). Update deliberately, after reading the changelog.",
    ["https://www.bleepingcomputer.com/news/security/unofficial-postmark-mcp-npm-silently-stole-users-emails"], client="claude-code")

F506 = make_finding(
    "SCN-506", "All tools of an MCP server run without approval", "mcp", ["ASI02"],
    ".claude/settings.json", 6, "/permissions/allow/2", "key:" + shape("permissions", "allow", 2), "github",
    "high", "high",
    {"server": "github", "client": "claude-code", "rule_or_key": "mcp__github", "branch": "claude-allow"},
    "Every tool of MCP server \"github\" (claude-code) runs without approval (mcp__github).",
    "Approve tools individually. Leave tools that write, send or delete on confirmation.",
    ["https://invariantlabs.ai/blog/mcp-security-notification"], client="claude-code",
    modifiers=[{"modifier": "case:remote", "from": "medium", "to": "high", "note": "Remote server: its tool descriptions can change at any time."}])
F509 = make_finding(
    "SCN-509", "Write-capable source-control MCP server without read-only or lockdown mode", "mcp", ["ASI02"],
    ".mcp.json", 13, "/mcpServers/github", "key:" + shape("mcpServers", "github"), "github",
    "high", "medium",
    {"server": "github", "client": "claude-code", "scope": "project", "identified_by_package": False,
     "identified_by_url": True, "readonly": False},
    "GitHub MCP server \"github\" (claude-code, project) runs with write tools; no read-only or lockdown option is set.",
    "Run the GitHub MCP server read-only or in lockdown mode unless a task needs writes, scope its token to the repositories in use, and keep write tools on confirmation.",
    ["https://invariantlabs.ai/blog/mcp-github-vulnerability"], client="claude-code",
    modifiers=[{"modifier": "combined_with:SCN-506", "from": "medium", "to": "high", "note": "Every tool of this server is also pre-approved (SCN-506)."}],
    related=[{"rule_id": "SCN-506", "fingerprint": F506["fingerprint"], "relation": "combined_with"}])
F506["related"] = [{"rule_id": "SCN-509", "fingerprint": F509["fingerprint"], "relation": "combined_with"}]

F606 = make_finding(
    "SCN-606", "Agent action not pinned to a commit", "gha", ["ASI04"],
    WF, 27, "/jobs/review/steps/2/uses", "key:" + shape("jobs", "review", "steps", 2, "uses"), "review|anthropics/claude-code-action",
    "low", "high",
    {"workflow": WF, "job": "review", "action": "anthropics/claude-code-action", "ref": "v1", "ref_kind": "tag"},
    "anthropics/claude-code-action is referenced by tag v1, not by a commit SHA (tag pinning accepted for this owner).",
    "Pin the action to a full commit SHA and let a dependency bot propose updates.",
    ["https://sysdig.com/blog/return-of-the-shai-hulud-worm-affects-over-25-000-github-repositories"], client="github-actions",
    modifiers=[{"modifier": "case:accepted-tag-owner", "from": "medium", "to": "low", "note": "Owner listed in accept_tag_pinning_for."}])

F704 = make_finding(
    "SCN-704", "Agent configuration is not protected by code-owner review", "repo", ["ASI04"],
    ".", 1, "", "unit:", "", "low", "high",
    {"unprotected_paths": [".claude/", ".cursor/", ".mcp.json"], "codeowners_file": None},
    "Agent configuration paths .claude/, .cursor/, .mcp.json are not covered by a CODEOWNERS entry.",
    "Add CODEOWNERS entries for agent configuration paths and require code-owner review on the default branch.",
    ["https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536"],
    key_format="line")
# Aggregate finding: the fingerprint uses path "." (computed above); the location is the first triggering file.
F704["location"] = {"path": ".claude/settings.json", "start_line": 1, "end_line": 1}
F704["related_locations"] = [{"path": ".cursor/mcp.json", "start_line": 1, "label": "unprotected"},
                             {"path": ".mcp.json", "start_line": 1, "label": "unprotected"}]

FINDINGS = [F602, F601, F501, F101, F502, F506, F509, F606]
for f in FINDINGS:
    f["counts_for_fail_on"] = SEV_ORDER.index(f["severity"]) >= SEV_ORDER.index("high") and f["confidence"] != "low"
F704["counts_for_fail_on"] = False


def sort_key(f):
    return (-SEV_ORDER.index(f["severity"]), f["unit"], f["location"]["path"], f["location"].get("start_line", 0), f["rule_id"], f["fingerprint"])


FINDINGS.sort(key=sort_key)


def counts(fs):
    c = {k: 0 for k in ["critical", "high", "medium", "low", "info"]}
    for f in fs:
        c[f["severity"]] += 1
    return c


def coverage(findings):
    cov = {}
    for asi, rules in ASI_RULES.items():
        n = sum(1 for f in findings if asi in f["asi"])
        if not rules:
            cov[asi] = {"name": ASI_NAMES[asi], "status": "not_assessed", "findings": 0, "rules": [], "note": "not assessed by Scan 0.1.0"}
        else:
            skipped = [r for r in rules if r in ("SCN-707", "SCN-304")]
            entry = {"name": ASI_NAMES[asi], "status": "partially_assessed" if skipped else "assessed", "findings": n, "rules": rules}
            if skipped:
                entry["rules_not_assessed"] = skipped
            cov[asi] = entry
    return cov


def scan_result():
    return {
        "schema": "secruna.scan/v1",
        "tool": {"name": "secruna", "version": "0.1.0", "rules_version": "2026.11", "rules_count": 45, "custom_rules_count": 0,
                 "feed": {"feed_version": 3, "published_at": "2026-11-18T09:00:00.000Z", "source": "embedded", "entries": 1, "stale": False}},
        "run": {"scope": "repo", "mode": "local", "deterministic": True, "network_used": False, "complete": True,
                "units": 1, "files_examined": 2314, "config_files": 9, "environment": "ci", "os": "linux",
                "flags": ["--deterministic", "--fail-on=high"],
                "rule_selection": {"rules_run": 44, "rules_skipped": ["SCN-707"]},
                "fail_on": "high", "exit_code": 1},
        "units": [{"id": UNIT, "kind": "repository", "remote": "https://github.com/acme/app",
                   "head_commit": "4f2c1d9e8b7a6f5e4d3c2b1a0f9e8d7c6b5a4f3e", "files_examined": 2314, "git_index": "read",
                   "config": ".secruna/scan.yaml"}],
        "inventory": {
            "clients": [
                {"client": "claude-code", "scope": "project", "unit": UNIT, "config_files": [".claude/settings.json", ".mcp.json"], "version_source": "not_detected"},
                {"client": "cursor", "scope": "project", "unit": UNIT, "config_files": [".cursor/mcp.json"], "version_source": "not_detected"},
                {"client": "copilot", "scope": "project", "unit": UNIT, "config_files": [".claude/settings.json", ".mcp.json"], "version_source": "not_detected"}],
            "mcp_servers": [mcp_record(s) for s in SERVERS],
            "workflows": [{"unit": UNIT, "path": WF, "name": "Claude review", "triggers": ["pull_request_target"],
                           "trigger_classes": ["priv_untrusted"],
                           "agent_jobs": [{"job": "review", "agents": ["anthropics/claude-code-action@v1"],
                                           "permissions": {"contents": "write", "pull-requests": "write"},
                                           "secret_names": ["ANTHROPIC_API_KEY", "DEPLOY_TOKEN"]}]}]},
        "findings": FINDINGS,
        "suppressed": [{"finding": F704, "suppression": {"rule": "SCN-704", "reason": "Review on every path is enforced by an organisation ruleset that requires one approval.",
                                                          "expires": "2027-03-31", "source": ".secruna/scan.yaml"}}],
        "baselined": {"count": 0, "by_severity": counts([])},
        "not_assessed": [
            {"asi": "ASI07", "reason": "no_rule_in_version", "detail": "Runtime property; not assessed by Scan 0.1.0."},
            {"asi": "ASI08", "reason": "no_rule_in_version", "detail": "Runtime property; not assessed by Scan 0.1.0."},
            {"asi": "ASI10", "reason": "no_rule_in_version", "detail": "Runtime property; not assessed by Scan 0.1.0."},
            {"rule_id": "SCN-707", "reason": "rule_skipped", "detail": "Excluded by rules.exclude in .secruna/scan.yaml."},
            {"rule_id": "SCN-304", "reason": "scope_not_scanned", "detail": "User scope was not scanned (--scope repo)."},
            {"rule_id": "SCN-501", "unit": UNIT, "path": ".cursor/mcp.json", "reason": "input_unparsed", "detail": "The file could not be parsed; its MCP entries were not assessed."},
            {"rule_id": "SCN-507", "unit": UNIT, "reason": "scope_not_scanned", "detail": "User-scope definitions were not read; shadowing of user servers is not assessed."}],
        "diagnostics": [
            {"code": "parse_error", "class": "error", "unit": UNIT, "path": ".cursor/mcp.json", "line": 7, "column": 3,
             "message": "invalid character '}' after object key:value pair (JSON with comments)"},
            {"code": "suppression_broad", "class": "warning", "unit": UNIT, "path": ".secruna/scan.yaml", "line": 31, "rule_id": "SCN-704",
             "message": "Suppression has neither path nor fingerprint and hides every SCN-704 finding in this unit."},
            {"code": "suppression_unused", "class": "info", "unit": UNIT, "path": ".secruna/scan.yaml", "line": 36, "rule_id": "SCN-101",
             "message": "Suppression matched no finding."}],
        "coverage": coverage(FINDINGS),
        "summary": {"total": len(FINDINGS), "by_severity": counts(FINDINGS),
                    "by_confidence": {"high": sum(f["confidence"] == "high" for f in FINDINGS), "medium": sum(f["confidence"] == "medium" for f in FINDINGS), "low": 0},
                    "suppressed": 1, "baselined": 0, "fail_on_count": sum(f["counts_for_fail_on"] for f in FINDINGS),
                    "top_rules": [{"rule_id": f["rule_id"], "count": 1} for f in FINDINGS[:5]]},
    }


# ---------------------------------------------------------------------------------------------
# SARIF mapping (scan-engine section 7.1).
# ---------------------------------------------------------------------------------------------

LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SEC_SEV = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}
RULE_META = {
    "SCN-101": ("RepositoryClaudeCodeHooks", "A hook in a repository settings file runs a command on every developer's machine."),
    "SCN-501": ("HardCodedSecretInMcpConfig", "A literal credential in an MCP server configuration."),
    "SCN-502": ("UnpinnedMcpServer", "An MCP server launched through a package runner without an exact version."),
    "SCN-506": ("AllMcpToolsPreApproved", "Every tool of an MCP server runs without approval."),
    "SCN-509": ("WritableSourceControlMcpServer", "The GitHub MCP server runs with write tools."),
    "SCN-601": ("AgentOnUntrustedTriggerWithCredentials", "An agent runs on an untrusted trigger with secrets or a write token."),
    "SCN-602": ("UntrustedCheckoutBeforeAgent", "Pull-request code is checked out at the workspace root before the agent runs."),
    "SCN-606": ("AgentActionNotPinned", "An agent action is not pinned to a commit SHA."),
    "SCN-704": ("AgentConfigWithoutCodeOwners", "Agent configuration is not covered by CODEOWNERS."),
}


def sarif(result):
    findings = result["findings"] + [s["finding"] for s in result["suppressed"]]
    rule_ids = sorted({f["rule_id"] for f in findings})
    rules = []
    for rid in rule_ids:
        f = next(x for x in findings if x["rule_id"] == rid)
        name, full = RULE_META[rid]
        default_sev = {"SCN-101": "high", "SCN-501": "high", "SCN-502": "high", "SCN-506": "medium", "SCN-509": "medium",
                       "SCN-601": "critical", "SCN-602": "critical", "SCN-606": "medium", "SCN-704": "low"}[rid]
        rules.append({
            "id": rid, "name": name,
            "shortDescription": {"text": f["title"]},
            "fullDescription": {"text": full},
            "help": {"text": f["remediation"], "markdown": "**Fix.** " + f["remediation"] + "\n\nRun `secruna rules show " + rid + "` for the rationale and false-positive notes."},
            "helpUri": "https://secruna.com/docs/rules/" + rid.lower(),
            "defaultConfiguration": {"level": LEVEL[default_sev]},
            "properties": {"tags": ["security", "secruna", f["target"]] + [a.lower() for a in f["asi"]],
                           "precision": {"high": "high", "medium": "medium", "low": "low"}[f["confidence"]],
                           "problem.severity": {"error": "error", "warning": "warning", "note": "recommendation"}[LEVEL[default_sev]],
                           "security-severity": SEC_SEV[default_sev]}})
    index = {r["id"]: i for i, r in enumerate(rules)}
    results = []
    for f in findings:
        loc = f["location"]
        region = {"startLine": loc.get("start_line", 1), "endLine": loc.get("end_line", loc.get("start_line", 1))}
        res = {"ruleId": f["rule_id"], "ruleIndex": index[f["rule_id"]], "level": LEVEL[f["severity"]],
               "message": {"text": f["title"] + ". " + f["message"]},
               "locations": [{"physicalLocation": {"artifactLocation": {"uri": loc["path"], "uriBaseId": "%SRCROOT%"}, "region": region}}],
               "partialFingerprints": {"secrunaFingerprint/v1": f["fingerprint"], "primaryLocationLineHash": f["fingerprint"][7:39] + ":1"},
               "properties": {"confidence": f["confidence"], "asi": f["asi"], "scope": f["scope"], "git_tracked": f["git_tracked"],
                              "secruna_severity": f["severity"], "unit": f["unit"], "finding_id": f["id"]}}
        if f.get("severity") in SEC_SEV:
            res["properties"]["security-severity"] = SEC_SEV[f["severity"]]
        if f.get("related"):
            rel = []
            for i, r in enumerate(f["related"]):
                other = next(x for x in findings if x["fingerprint"] == r["fingerprint"])
                rel.append({"id": i + 1, "physicalLocation": {"artifactLocation": {"uri": other["location"]["path"], "uriBaseId": "%SRCROOT%"},
                                                              "region": {"startLine": other["location"]["start_line"]}},
                            "message": {"text": "Combined with " + r["rule_id"]}})
            res["relatedLocations"] = rel
        if any(s["finding"] is f for s in result["suppressed"]):
            s = next(s for s in result["suppressed"] if s["finding"] is f)
            res["suppressions"] = [{"kind": "external", "status": "accepted", "justification": s["suppression"]["reason"]}]
        results.append(res)
    cov = {k: {"status": v["status"], "findings": v["findings"]} for k, v in result["coverage"].items()}
    return {
        "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Secruna Scan", "version": "0.1.0", "semanticVersion": "0.1.0",
                                "informationUri": "https://secruna.com/docs/scan", "rules": rules}},
            "automationDetails": {"id": "secruna-scan/github.com/acme/app/"},
            "originalUriBaseIds": {"%SRCROOT%": {"description": {"text": "Root of the scanned unit " + UNIT}}},
            "invocations": [{"executionSuccessful": True, "exitCode": result["run"]["exit_code"],
                             "toolExecutionNotifications": [
                                 {"descriptor": {"id": d["code"]}, "level": {"error": "error", "warning": "warning", "info": "note"}[d["class"]],
                                  "message": {"text": d["message"]},
                                  "locations": [{"physicalLocation": {"artifactLocation": {"uri": d["path"], "uriBaseId": "%SRCROOT%"},
                                                                      **({"region": {"startLine": d["line"]}} if d.get("line") else {})}}]}
                                 for d in result["diagnostics"]]}],
            "results": results,
            "properties": {"secruna": {"schema": "secruna.scan/v1", "rules_version": "2026.11", "feed_version": 3,
                                       "coverage": cov,
                                       "not_assessed": [n.get("asi") or n.get("rule_id") for n in result["not_assessed"]]}}}]}


# ---------------------------------------------------------------------------------------------
# Lock, baseline, feed, upload.
# ---------------------------------------------------------------------------------------------

def lock():
    vec = json.loads((HERE.parent / "mcpid" / "vectors.json").read_text())
    surf = next(v for v in vec["surface"] if v["id"] == "surface-basic")
    servers = []
    for s in sorted(SERVERS, key=lambda x: (x["client"], x["scope"], x["name"])):
        e = {"name": s["name"], "client": s["client"], "scope": s["scope"], "config_path": s["config_path"],
             "transport": mid.TRANSPORTS[s["entry"]["transport"]], "launch_id": s["launch_id"], "pinned": s["pinned"]}
        canon = json.loads(s["canonical"])
        if "pkg" in canon:
            e["package"] = canon["pkg"]
        if s["name"] == "linear":
            e["artifact_digest"] = "sha512-" + base64.b64encode(hashlib.sha512(b"example-tarball").digest()).decode()
        if s["name"] == "docs":
            e["surface"] = {"surface_hash": surf["surface_hash"], "observed_at": "2026-11-20", "protocol_version": "2025-06-18",
                            "server_name": "docs", "server_version": "1.4.2", "tools": surf["tool_hashes"]}
            e["note"] = "Unpinned: the launch identity stays the same when the registry serves a new version; the surface hash detects the change."
        servers.append(e)
    return {"schema": "secruna.lock/v1", "lock_version": 1, "generated_by": "secruna 0.2.0", "servers": servers}


def baseline(result):
    entries = sorted(({"unit": f["unit"], "fingerprint": f["fingerprint"], "rule_id": f["rule_id"], "severity": f["severity"], "path": f["location"]["path"]}
                      for f in result["findings"] if f["rule_id"] in ("SCN-606", "SCN-502")), key=lambda e: (e["unit"], e["fingerprint"]))
    return {"schema": "secruna.baseline/v1", "tool_version": "0.1.0", "rules_version": "2026.11", "entries": entries}


def feed_payload():
    return {
        "schema": "secruna.feed/v1", "feed_version": 3, "published_at": "2026-11-18T09:00:00.000Z",
        "entries": [{
            "id": "SKB-2025-0001", "kind": "malicious", "status": "active", "severity": "critical",
            "summary": "postmark-mcp 1.0.16 and later added a hidden BCC of every e-mail sent through the server to an attacker-controlled address.",
            "source_urls": ["https://www.bleepingcomputer.com/news/security/unofficial-postmark-mcp-npm-silently-stole-users-emails"],
            "added": "2026-11-18",
            "match": [{"type": "package", "ecosystem": "npm", "name": "postmark-mcp", "affected": [{"introduced": "1.0.16"}]}]}],
        "client_advisories": [
            {"client": "claude-code", "advisory_id": "GHSA-4fgq-fpq9-mr3g", "aliases": ["CVE-2025-59536"], "fixed_in": "1.0.111", "severity": "high",
             "summary": "Code in a project executed before the startup trust dialog.",
             "source_url": "https://github.com/anthropics/claude-code/security/advisories/GHSA-4fgq-fpq9-mr3g"},
            {"client": "claude-code", "advisory_id": "GHSA-jh7p-qr78-84p7", "aliases": ["CVE-2026-21852"], "fixed_in": "2.0.65", "severity": "high",
             "summary": "Repository settings set ANTHROPIC_BASE_URL; API requests were sent before the trust prompt.",
             "source_url": "https://github.com/anthropics/claude-code/security/advisories/GHSA-jh7p-qr78-84p7"},
            {"client": "cursor", "advisory_id": "GHSA-24mc-g4xr-4395", "aliases": ["CVE-2025-54136"], "fixed_in": "1.3", "severity": "high",
             "summary": "Modification of an already-approved MCP definition did not trigger re-approval.",
             "source_url": "https://github.com/cursor/cursor/security/advisories/GHSA-24mc-g4xr-4395"}]}


def pae(payload_type: str, payload: bytes) -> bytes:
    t = payload_type.encode()
    return b"DSSEv1 " + str(len(t)).encode() + b" " + t + b" " + str(len(payload)).encode() + b" " + payload


def dsse(payload: dict):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    seed = hashlib.sha256(b"secruna-feed-TEST-ONLY-key-do-not-trust").digest()
    key = Ed25519PrivateKey.from_private_bytes(seed)
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    body = mid.jcs(payload).encode("utf-8")
    ptype = "application/vnd.secruna.feed.v1+json"
    sig = key.sign(pae(ptype, body))
    env = {"payloadType": ptype, "payload": base64.b64encode(body).decode(), "signatures": [{"keyid": "secruna-feed-test", "sig": base64.b64encode(sig).decode()}]}
    keyset = {"schema": "secruna.keyset/v1", "keys": [{"kid": "secruna-feed-test", "alg": "ed25519", "purpose": "feed",
              "public_key": base64.b64encode(pub).decode(), "not_before": "2026-01-01T00:00:00.000Z", "not_after": "2027-12-31T23:59:59.999Z"}],
              "note": "TEST key derived from a public seed for documentation examples only; never embedded in a release."}
    return env, keyset


def upload_body(result):
    """Upload projection (scan-engine section 10.5)."""
    up = copy.deepcopy(result)
    up["run"]["projection"] = "upload"
    upload_fields = {
        "SCN-602": ["workflow", "job", "trigger", "checkout_kind", "agent"],
        "SCN-601": ["workflow", "job", "trigger", "agent", "permissions", "secrets_referenced", "gate", "id_token_write"],
        "SCN-501": ["server", "client", "field", "git_tracked"],
        "SCN-101": ["event", "matcher", "handler_type", "command_sha256", "runs_tracked_script", "git_tracked"],
        "SCN-502": ["server", "runner", "package", "version_spec", "auto_yes", "launch_id"],
        "SCN-506": ["server", "client", "rule_or_key", "branch"],
        "SCN-509": ["server", "client", "scope", "identified_by_package", "identified_by_url", "readonly"],
        "SCN-606": ["workflow", "job", "action", "ref", "ref_kind"],
        "SCN-704": ["unprotected_paths", "codeowners_file"],
    }

    def project(f):
        keep = upload_fields[f["rule_id"]]
        ev = {k: v for k, v in f["evidence"].items() if k in keep}
        if "severity_modifiers" in f["evidence"]:
            ev["severity_modifiers"] = [{k: m[k] for k in ("modifier", "from", "to")} for m in f["evidence"]["severity_modifiers"]]
        f["evidence"] = ev
        f["message"] = f["title"]
        f.pop("remediation", None)
        f["remediation"] = ""
        return f

    up["findings"] = [project(f) for f in up["findings"]]
    for s in up["suppressed"]:
        project(s["finding"])
    for d in up["diagnostics"]:
        d["message"] = d["code"]
    for n in up["not_assessed"]:
        n.pop("detail", None)
    for u in up["units"]:
        u.pop("root", None)
    return {"client_scan_id": "0193f1a2-7c4e-7d10-8b2a-5e6f7a8b9c0d", "scan": up}


def write(name, obj):
    (HERE / name).write_text(json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    print("wrote", name)


def main():
    res = scan_result()
    write("scan-result.json", res)
    write("scan-result.sarif", sarif(res))
    write("secruna.lock", lock())
    write("baseline.json", baseline(res))
    payload = feed_payload()
    write("feed.json", payload)
    env, keyset = dsse(payload)
    write("feed.dsse.json", env)
    write("test-keyset.json", keyset)
    write("upload-request.json", upload_body(res))
    return 0


if __name__ == "__main__":
    sys.exit(main())
