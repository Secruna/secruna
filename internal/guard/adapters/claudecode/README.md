# `internal/guard/adapters/claudecode`

Claude Code: client payload to Action, and decision to client response.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Guard v0.1 (G1) |
| May import (besides the standard library and approved libraries) | `pkg/action` |
| Imported by | `internal/guard/hook`, `compile`, `apply` |
| Design | Design notes (private): guard-runtime §4, claude-code notes |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../../docs/dependency-rules.md)) |
| Status | **Prototype.** `Decode` (the allow-listed members of guard-runtime §4.1 per event; a repeated member is refused; Cursor and Copilot payloads recognised; the once-per-session `client.unsupported` record for Copilot is not written yet), `Payload.Action` (through `pkg/action.Normalise`) and `Render` (the form of every row of the `PreToolUse` output table with the reason text the caller gives; nothing for post-execution and lifecycle events). `internal/guard/hook` calls it. The command of `Monitor` is classified like `Bash` for paths and hosts, kind stays `other`; the `shell` member stays absent (§2.1) |

The tests import `pkg/schema` for the time of the hook environment (`action.Env.Time`) and `pkg/mcpid` for
the server definitions of that environment (`action.Env.MCPServers`).
