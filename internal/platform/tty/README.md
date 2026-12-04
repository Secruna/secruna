# `internal/platform/tty`

Operating-system differences: terminal detection.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | — |
| Imported by | all `internal/*` |
| Design | Design notes (private): tech-stack §3.1 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | **Prototype**: the "not an agent, interactive terminal" check of guard-runtime §12.5. Windows refuses (no process tree yet) |

The first task that implements this package deletes `placeholder.go` and `placeholder_test.go`, keeps `doc.go`,
and replaces the status row.
