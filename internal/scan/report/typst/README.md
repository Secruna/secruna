# `internal/scan/report/typst`

PDF rendering of a scan report through the Typst subprocess.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.2 (S2) |
| May import (besides the standard library and approved libraries) | `pkg/schema` |
| Imported by | `internal/scan/report` |
| Design | Design notes (private): scan-engine §6, ADR 0016 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../../docs/dependency-rules.md)) |
| Status | **Placeholder.** The repository bootstrap created this package with no behaviour |

The first task that implements this package deletes `placeholder.go` and `placeholder_test.go`, keeps `doc.go`,
and replaces the status row.
