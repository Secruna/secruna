# `internal/guard/hook`

The hook entry point: read payload, adapt, classify, evaluate, respond, log.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Guard v0.1 (G1) |
| May import (besides the standard library and approved libraries) | `internal/guard/adapters`, `pkg/*`, `state`, `eventlog`, `grants`, `selfprotect`. Not `internal/controlclient`: its `net/http` must stay off the fast path, so the caller passes the approvals client in (`MainWith`, `ApprovalsFactory`) |
| Imported by | `cmd/secruna` |
| Design | Design notes (private): guard-runtime §2, §9, ADR 0003 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | Pipeline (§2.2) and failure rule (§9) for Claude Code, Cursor and Codex: decode per client, the Cursor first-event rule with its record under `state/dedup/cursor-<Kc>.json` (§4.2), Ask resolution with the local grant, render per client. In practice every Ask resolves to the out-of-band refusal with a decision id (or a deny when unattended): the native prompt needs a row of the capability table for the client's version, and the hook reads no Claude Code or Codex version, passes the surface as `cli` only, and the table holds one Claude Code row; Cursor deferral to `beforeShellExecution` needs observed co-firing, and that table is empty. On an enrolled device it spawns `secruna sync --background` detached (§2.6) by the absolute `binary.path` of `applied.json`, with `os.StartProcess`, never `os/exec`. The approver route of an enrolled device (§4.4 step 3) goes through the `ApprovalFunc` the caller passes to `MainWith`; it extends the deadline to `hold_s + 5` s, maps each answer to its outcome and message (§3.1, §3.2) and applies `on_unreachable` (`ask_self` only in interactive sessions, through the local grant, never the native prompt). Without a client (`Main`), an enrolled device treats Control as unreachable. On an enrolled device the organisation and team layers come from the held bundle, verified by sync and staged for the compiled-policy cache (`held_bundle_test.go`); `Precompile` is what `secruna sync` calls to compile for the repository contexts the hook has seen. Not yet: the native prompt and Cursor deferral as described, the binary passing the approvals client to `MainWith` |
