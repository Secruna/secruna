# `internal/guard/selfprotect`

Detection of edits to policy, hooks and Guard state; integrity manifest.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Guard v0.1 (G1) |
| May import (besides the standard library and approved libraries) | `internal/guard/state`, `internal/config` (the key registry of `config set\|unset`) |
| Imported by | `internal/guard/hook`, `internal/guard/doctor` |
| Design | Design notes (private): guard-runtime §10 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | **Placeholder.** The repository bootstrap created this package with no behaviour |

The first task that implements this package deletes `placeholder.go` and `placeholder_test.go`, keeps `doc.go`,
and replaces the status row.
