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
| Status | Pipeline (§2.2) and failure rule (§9) for Claude Code, Cursor and Codex: decode per client, the Cursor first-event rule with its record under `state/dedup/cursor-<Kc>.json` (§4.2), Ask resolution with the local grant, render per client. In practice every Ask resolves to the out-of-band refusal with a decision id (or a deny when unattended): the native prompt needs a row of the capability table for the client's version, and the hook reads no Claude Code or Codex version, passes the surface as `cli` only, and the table holds one Claude Code row; Cursor deferral to `beforeShellExecution` needs observed co-firing, and that table is empty. On an enrolled device it spawns `secruna sync --background` detached (§2.6) by the absolute `binary.path` of `applied.json`, with `os.StartProcess`, never `os/exec`. Not yet: the native prompt and Cursor deferral as described, the approver route through Control, the org layer from a Control bundle |
