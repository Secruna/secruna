# `internal/guard/doctor`

Guard health checks.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Guard v0.1 (G1) |
| May import (besides the standard library and approved libraries) | `internal/guard/eventlog`, `internal/guard/state`, `internal/guard/hook` (`CheckHome`) |
| Imported by | `internal/cli` |
| Design | Design notes (private): guard-runtime §13 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | Partial: `DetectClaudePlugin` (§11.5) and `CheckRegistrationHome` (§13.2 check 10, ADR 0023) over caller-supplied bytes; `Run` with checks 1 to 8, 10 (with the `env` block of the install's JSON settings files; not Codex `config.toml`), the maintenance warning (`maintenance.go`) and check 9 (Control, enrolled devices only) through a probe the caller supplies; the `managed_config` line, only when a managed configuration exists, from a check the caller supplies |

The first task that implements this package deletes `placeholder.go` and `placeholder_test.go`, keeps `doc.go`,
and replaces the status row.
