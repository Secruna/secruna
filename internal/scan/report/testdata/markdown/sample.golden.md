# Secruna Scan report

Secruna 0.1.0 · rules 2026.11 · known-bad feed 2026-11-01 · no network used
> **Warning:** the known-bad feed staleness: not assessed; no scan-time decision is recorded.

## Summary

| Severity | Findings |
|---|---|
| critical | 2 |
| high | 2 |
| medium | 1 |
| low | 1 |
| info | 1 |

| OWASP Agentic Top 10 | Findings |
|---|---|
| ASI01 Agent Goal Hijack | 1 |
| ASI02 Tool Misuse | 0 |
| ASI03 Identity & Privilege Abuse | 1 |
| ASI04 Agentic Supply Chain Vulnerabilities | 3 |
| ASI05 Unexpected Code Execution | 2 (partially assessed; not assessed: SCN-303) |
| ASI06 Memory & Context Poisoning | 0 |
| ASI07 Insecure Inter-Agent Communication | not assessed by Scan 0.1.0 |
| ASI08 Cascading Failures | not assessed by Scan 0.1.0 |
| ASI09 Human-Agent Trust Exploitation | 0 |
| ASI10 Rogue Agents | not assessed by Scan 0.1.0 |

Scope: 1 repository (github.com/acme/app) · scope repo · scan complete

## Inventory

### Agent clients

| Client | Scope | Unit | Configuration files |
|---|---|---|---|
| Claude Code | project | github.com/acme/app | `.claude/settings.json` |
| Cursor | project | github.com/acme/app | `.cursor/mcp.json` |

### MCP servers

| Name | Client | Scope | Unit | Transport | Command or host | Pinned | Identity |
|---|---|---|---|---|---|---|---|
| docs | Claude Code | project | github.com/acme/app | stdio | `npx` | no | sl1:3f9a0c1b2d4e |
| linear | Claude Code | project | github.com/acme/app | stdio | `npx` | yes | sl1:a1b2c3d4e5f6 |
| search | Cursor | project | github.com/acme/app | http | https&#58;//mcp.example.com | unknown | sl1:0123456789ab |

### Workflows with agents

| Workflow | Unit | Triggers | Agent jobs | Permissions |
|---|---|---|---|---|
| `.github/workflows/claude-review.yml` | github.com/acme/app | pull\_request\_target | review: anthropics/claude-code-action | review: not recorded |
| `.github/workflows/claude.yml` | github.com/acme/app | issue\_comment | claude: anthropics/claude-code-action | claude: not recorded |

## Findings

### CRITICAL · SCN-602 · Untrusted pull-request code checked out before the agent runs

- Where: `.github/workflows/claude-review.yml:21` (field /jobs/review) · unit github.com/acme/app
- Evidence: job review · pull\_request\_target
- Why: the rationale of SCN-602 is shown by secruna rules show SCN-602
- Incident: https&#58;//example.com/incidents/pwn-request
- Fix: check out the base ref at the workspace root; put the PR head in a subdirectory.
- OWASP: ASI01, ASI05

### CRITICAL · SCN-501 · Hard-coded secret in MCP server configuration

- Where: `.mcp.json:9` (field /mcpServers/linear/env/LINEAR\_API\_KEY) · unit github.com/acme/app
- Evidence: server "linear" · env.LINEAR\_API\_KEY · looks like bearer\_literal (lin\_…, 48 chars)
- Why: the rationale of SCN-501 is shown by secruna rules show SCN-501
- Incident: none recorded
- Fix: rotate this credential; replace the literal with ${LINEAR\_API\_KEY}.
- OWASP: ASI03

### HIGH · SCN-101 · Repository-committed Claude Code hooks

- Where: `.claude/settings.json:14` · unit github.com/acme/app
- Evidence: PreToolUse → "node .claude/hooks/check.js"   (tracked script)
- Why: the rationale of SCN-101 is shown by secruna rules show SCN-101
- Incident: none recorded
- Fix: review the handler; protect .claude/ with code-owner review.
- OWASP: ASI05

### HIGH · SCN-502 · MCP server not pinned to a version

- Where: `.mcp.json:4` · unit github.com/acme/app
- Evidence: server "docs" · npx -y &#64;acme/docs-mcp (no version)
- Why: the rationale of SCN-502 is shown by secruna rules show SCN-502
- Incident: none recorded
- Fix: pin to an exact version, e.g. &#64;acme/docs-mcp&#64;1.4.2.
- OWASP: ASI04

### MEDIUM · SCN-606 · Agent action not pinned to a commit

- Where: `.github/workflows/claude-review.yml:27` · unit github.com/acme/app
- Evidence: anthropics/claude-code-action&#64;v1 (tag)
- Why: the rationale of SCN-606 is shown by secruna rules show SCN-606
- Incident: none recorded
- Fix: none given
- OWASP: ASI04

### LOW · SCN-704 · Agent configuration is not protected by code-owner review

- Where: `.` · unit github.com/acme/app
- Evidence: .claude/, .cursor/, .mcp.json — no CODEOWNERS entry
- Why: the rationale of SCN-704 is shown by secruna rules show SCN-704
- Incident: none recorded
- Fix: none given
- OWASP: ASI01

### INFO · SCN-708 · Agent instructions file present

- Where: `AGENTS.md:1` · unit github.com/acme/app
- Evidence: read by Claude Code and Codex
- Why: the rationale of SCN-708 is shown by secruna rules show SCN-708
- Incident: none recorded
- Fix: keep the file under code-owner review.
- OWASP: none

## Suppressed findings

| Rule | Location | Reason | Expires |
|---|---|---|---|
| SCN-502 | `.cursor/mcp.json:3` | internal mirror pins the package \| reviewed by Alice | 2027-01-31 |

## Baselined

0 findings are baselined.

| Severity | Findings |
|---|---|
| critical | 0 |
| high | 0 |
| medium | 0 |
| low | 0 |
| info | 0 |

## Could not be read

| Path | Class | Message |
|---|---|---|
| `.codex/config.toml:7` | error | expected '=' after key |
| `.cursor/rules/big.mdc` | warning | file larger than the limit; not read |

## Not assessed

ASI categories without rules in Scan 0.1.0: ASI07, ASI08, ASI10.

| Rule | ASI | Unit | Path | Reason | Detail |
|---|---|---|---|---|---|
| SCN-303 | ASI05 | github.com/acme/app | `.codex/config.toml` | input\_unparsed | configuration did not parse |

Scopes not scanned: user (this machine's agent settings; use --scope user or --scope all).

## Limits of this scan

- This scan reads configuration at rest only; it does not observe what an agent does when it runs.
- No MCP server was contacted unless introspection ran.
- MCP tool descriptions and annotations were read only from servers that introspection contacted; annotations are declared by the server itself and were not verified.
- No secret was validated; a value that looks like a credential is reported without being tried.
- Remote composite actions and reusable workflows were not fetched.
- Variables from a different shell environment may relocate configuration that this scan did not read.
- Cursor IDE application state, MDM and registry policy sources were not read.
- A clean report is not a guarantee of absence of issues.
