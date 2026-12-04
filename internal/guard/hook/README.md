# `internal/guard/hook`

The hook entry point: read payload, adapt, classify, evaluate, respond, log.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Guard v0.1 (G1) |
| May import (besides the standard library and approved libraries) | `internal/guard/adapters`, `pkg/*`, `state`, `eventlog`, `grants`, `selfprotect`, `internal/controlclient` (approver-routed Ask only) |
| Imported by | `cmd/secruna` |
| Design | Design notes (private): guard-runtime §2, §9, ADR 0003 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | Pipeline (§2.2) and failure rule (§9) for Claude Code, Cursor and Codex: decode per client, the Cursor first-event rule with its record under `state/dedup/cursor-<Kc>.json` (§4.2), Ask resolution with the local grant, render per client. Not yet: the approver route through Control, the org layer from a Control bundle |
