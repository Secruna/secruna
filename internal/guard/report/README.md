# `internal/guard/report`

Local Guard reports.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Guard v0.1 (G1) |
| May import (besides the standard library and approved libraries) | `internal/guard/eventlog`, `internal/guard/state`, `pkg/schema`, `pkg/secrets` |
| Imported by | `internal/cli` |
| Design | Design notes (private): guard-runtime §13 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | **Report.** `guard report` (§13.3): reading the daily files, totals, Ask per day, top groups, never-fired rules, the six recommendation rules; display redaction (R7) shared with `guard log` |

The first task that implements this package deletes `placeholder.go` and `placeholder_test.go`, keeps `doc.go`,
and replaces the status row.
