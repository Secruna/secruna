# Secruna Scan report

Generated 2026-11-22 14:05 UTC · Secruna 0.1.0 · rules 2026.11 · known-bad feed 2026-11-01 · no network used
> **Warning:** the known-bad feed staleness: not assessed; no scan-time decision is recorded.

## Summary

| Severity | Findings |
|---|---|
| critical | 3 |
| high | 3 |
| medium | 2 |
| low | 1 |
| info | 2 |

| OWASP Agentic Top 10 | Findings |
|---|---|
| ASI01 Agent Goal Hijack | 9 (partially assessed; not assessed: SCN-501, SCN-502, SCN-602, SCN-606, SCN-708) |
| ASI02 Tool Misuse | 0 |
| ASI03 Identity & Privilege Abuse | 2 |
| ASI04 Agentic Supply Chain Vulnerabilities | 0 (partially assessed; not assessed: SCN-801) |
| ASI05 Unexpected Code Execution | 9 (partially assessed; not assessed: SCN-501, SCN-502, SCN-602, SCN-606, SCN-704, SCN-708) |
| ASI06 Memory & Context Poisoning | 0 |
| ASI07 Insecure Inter-Agent Communication | not assessed by Scan 0.1.0 |
| ASI08 Cascading Failures | not assessed by Scan 0.1.0 |
| ASI09 Human-Agent Trust Exploitation | 0 (partially assessed; not assessed: SCN-801) |
| ASI10 Rogue Agents | not assessed by Scan 0.1.0 |

Scope: 4 repositories, user configuration (github.com/acme/api, github.com/acme/app, github.com/acme/docs, github.com/acme/web, user:3, user:alice-laptop) · scope all · scan complete

## Inventory

### Agent clients

| Client | Scope | Unit | Configuration files |
|---|---|---|---|
| Claude Code | project | github.com/acme/api | `.claude/settings.json` |
| Claude Code | local | github.com/acme/app | `.claude/settings.local.json` |
| Claude Code | project | github.com/acme/app | `.claude/settings.json` |
| Cursor | project | github.com/acme/app | `.cursor/mcp.json` |
| Codex | project | github.com/acme/docs | `.codex/config.toml` |
| Claude Code | project | github.com/acme/web | `.claude/settings.json` |
| Claude Code | user | user:3 | `~/.claude.json` |
| Claude Code | user | user:alice-laptop | `~/.claude.json` |

### MCP servers

| Name | Client | Scope | Unit | Transport | Command or host | Pinned | Identity |
|---|---|---|---|---|---|---|---|
| docs | Claude Code | project | github.com/acme/api | stdio | `npx` | no | sl1:111111111111 |
| docs | Claude Code | project | github.com/acme/app | stdio | `npx` | no | sl1:111111111111 |
| linear | Claude Code | project | github.com/acme/app | stdio | `npx` | yes | sl1:222222222222 |
| docs-search | Cursor | project | github.com/acme/app | stdio | `npx` | no | sl1:111111111111 |
| search | Codex | project | github.com/acme/docs | stdio | `npx` | unknown | sl1:333333333333 |
| documentation | Claude Code | project | github.com/acme/web | stdio | `npx` | no | sl1:111111111111 |

### Workflows with agents

| Workflow | Unit | Triggers | Agent jobs | Permissions |
|---|---|---|---|---|
| `.github/workflows/claude-review.yml` | github.com/acme/app | pull\_request | review: anthropics/claude-code-action | review: not recorded |
| `.github/workflows/claude.yml` | github.com/acme/app | pull\_request | review: anthropics/claude-code-action | review: not recorded |
| `.github/workflows/claude.yml` | github.com/acme/web | pull\_request | review: anthropics/claude-code-action | review: not recorded |

## Organisation summary

6 units were assessed.

| Severity | Findings |
|---|---|
| critical | 3 |
| high | 3 |
| medium | 2 |
| low | 1 |
| info | 2 |

### Top rules

| Rule | Findings | Units |
|---|---|---|
| SCN-501 | 3 | 3 |
| SCN-602 | 2 | 2 |
| SCN-606 | 2 | 2 |
| SCN-708 | 2 | 1 |
| SCN-502 | 1 | 1 |

### Agent clients by units

| Client | Units |
|---|---|
| Claude Code | 5 |
| Codex | 1 |
| Cursor | 1 |

### MCP servers by frequency

| Identity | Name | Units | Pinned |
|---|---|---|---|
| sl1:111111111111 | docs | 3 | no |
| sl1:222222222222 | linear | 1 | yes |
| sl1:333333333333 | search | 1 | unknown |

## Per-repository table

| Unit | Critical | High | Medium | Low | Info | Clients | MCP servers | Workflows with agents |
|---|---|---|---|---|---|---|---|---|
| github.com/acme/web | 1 | 1 | 0 | 0 | 0 | Claude Code | 1 | 1 |
| github.com/acme/api | 1 | 0 | 1 | 0 | 0 | Claude Code | 1 | 0 |
| github.com/acme/app | 1 | 0 | 1 | 0 | 0 | Claude Code, Cursor | 2 | 2 |
| user:3 | 0 | 1 | 0 | 0 | 0 | Claude Code | 0 | 0 |
| user:alice-laptop | 0 | 1 | 0 | 0 | 0 | Claude Code | 0 | 0 |
| github.com/acme/docs | 0 | 0 | 0 | 1 | 2 | Codex | 1 | 0 |

## Findings

### CRITICAL · SCN-602 · Untrusted pull-request code checked out before the agent runs

- Where: `.github/workflows/agent.yml:12` · unit github.com/acme/api
- Evidence: fixture finding
- Why: the rationale of SCN-602 is shown by secruna rules show SCN-602
- Incident: none recorded
- Fix: none given
- OWASP: ASI01, ASI05

### CRITICAL · SCN-501 · Hard-coded secret in MCP server configuration

- Where: `.mcp.json:9` · unit github.com/acme/app
- Evidence: fixture finding
- Why: the rationale of SCN-501 is shown by secruna rules show SCN-501
- Incident: none recorded
- Fix: none given
- OWASP: ASI01, ASI05

### CRITICAL · SCN-602 · Untrusted pull-request code checked out before the agent runs

- Where: `.github/workflows/claude.yml:21` · unit github.com/acme/web
- Evidence: fixture finding
- Why: the rationale of SCN-602 is shown by secruna rules show SCN-602
- Incident: none recorded
- Fix: none given
- OWASP: ASI01, ASI05

### HIGH · SCN-502 · MCP server not pinned to a version

- Where: `.mcp.json:3` · unit github.com/acme/web
- Evidence: fixture finding
- Why: the rationale of SCN-502 is shown by secruna rules show SCN-502
- Incident: none recorded
- Fix: none given
- OWASP: ASI01, ASI05

### HIGH · SCN-501 · Literal secret in MCP server configuration

- Where: `~/.claude.json` (field /mcpServers/acme-tracker/env/ACME\_TOKEN) · unit user:3
- Evidence: fixture finding
- Why: the rationale of SCN-501 is shown by secruna rules show SCN-501
- Incident: none recorded
- Fix: none given
- OWASP: ASI03

### HIGH · SCN-501 · Literal secret in MCP server configuration

- Where: `~/.claude.json` (field /mcpServers/acme-tracker/env/ACME\_TOKEN) · unit user:alice-laptop
- Evidence: fixture finding
- Why: the rationale of SCN-501 is shown by secruna rules show SCN-501
- Incident: none recorded
- Fix: none given
- OWASP: ASI03

### MEDIUM · SCN-606 · Agent workflow token has write permissions

- Where: `.github/workflows/agent.yml:4` · unit github.com/acme/api
- Evidence: fixture finding
- Why: the rationale of SCN-606 is shown by secruna rules show SCN-606
- Incident: none recorded
- Fix: none given
- OWASP: ASI01, ASI05

### MEDIUM · SCN-606 · Agent workflow token has write permissions

- Where: `.github/workflows/claude.yml:5` · unit github.com/acme/app
- Evidence: fixture finding
- Why: the rationale of SCN-606 is shown by secruna rules show SCN-606
- Incident: none recorded
- Fix: none given
- OWASP: ASI01, ASI05

### LOW · SCN-704 · Agent configuration is not protected by code-owner review

- Where: `.` · unit github.com/acme/docs
- Evidence: fixture finding
- Why: the rationale of SCN-704 is shown by secruna rules show SCN-704
- Incident: none recorded
- Fix: none given
- OWASP: ASI01, ASI05

### INFO · SCN-708 · Agent instructions file present

- Where: `AGENTS.md:1` · unit github.com/acme/docs
- Evidence: fixture finding
- Why: the rationale of SCN-708 is shown by secruna rules show SCN-708
- Incident: none recorded
- Fix: none given
- OWASP: ASI01, ASI05

### INFO · SCN-708 · Agent instructions file present

- Where: `docs/AGENTS.md:1` · unit github.com/acme/docs
- Evidence: fixture finding
- Why: the rationale of SCN-708 is shown by secruna rules show SCN-708
- Incident: none recorded
- Fix: none given
- OWASP: ASI01, ASI05

## Suppressed findings

| Rule | Location | Reason | Expires |
|---|---|---|---|
| SCN-501 | `.codex/config.toml:2` | test credential, reviewed by Alice | 2027-01-31 |
| SCN-702 | `~/.zshrc:3` | alias reviewed | never |
| SCN-702 | `~/.zshrc:3` | alias reviewed | never |

## Baselined

3 findings are baselined.

| Severity | Findings |
|---|---|
| critical | 0 |
| high | 0 |
| medium | 0 |
| low | 2 |
| info | 0 |

## Could not be read

| Path | Class | Message |
|---|---|---|
| `~/.codex/config.toml` | warning | does not parse |
| `~/.codex/config.toml` | warning | does not parse |

## Not assessed

ASI categories without rules in Scan 0.1.0: ASI07, ASI08, ASI10.

| Rule | ASI | Unit | Path | Reason | Detail |
|---|---|---|---|---|---|
| SCN-801 | — | user:3 | — | input\_unparsed | — |
| SCN-801 | — | user:alice-laptop | — | input\_unparsed | — |

Scopes not scanned: none.

## Limits of this scan

- This scan reads configuration at rest only; it does not observe what an agent does when it runs.
- No MCP server was contacted unless introspection ran.
- MCP tool descriptions and annotations were read only from servers that introspection contacted; annotations are declared by the server itself and were not verified.
- No secret was validated; a value that looks like a credential is reported without being tried.
- Remote composite actions and reusable workflows were not fetched.
- Variables from a different shell environment may relocate configuration that this scan did not read.
- Cursor IDE application state, MDM and registry policy sources were not read.
- A clean report is not a guarantee of absence of issues.
