# `internal/guard/adapters/codex`

Codex: client payload to Action, and decision to client response.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Guard v0.1 (G1) |
| May import (besides the standard library and approved libraries) | `pkg/action` |
| Imported by | `internal/guard/hook`, `compile`, `apply` |
| Design | Design notes (private): guard-runtime §4, codex notes |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../../docs/dependency-rules.md)) |
| Status | **Prototype.** `Decode` (the allow-listed members of guard-runtime §4.3 per event; of `tool_response` only the outcome `success`, `failure` or `unknown`), `Payload.Action` (through `pkg/action.Normalise` and the Codex rows of `clientmap.yaml`: `apply_patch` paths, longest configured MCP server name, `spawn_agent`/`Agent` as `subagent` with the type of `agent_type`) and `Render` (the output table of §4.3; never `permissionDecision: "ask"`). `internal/guard/hook` calls all three for `--client codex` |

The tests read `pkg/schema` for the time of the hook environment and `pkg/mcpid` for configured MCP servers.
