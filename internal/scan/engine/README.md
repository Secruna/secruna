# `internal/scan/engine`

Orchestration, determinism, finding construction and fingerprints.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | `internal/scan/discover`, `parse`, `rules`, `baseline` |
| Imported by | `internal/cli`, `internal/mcpserver` |
| Design | Design notes (private): scan-engine §1, §5 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | **Placeholder.** The repository bootstrap created this package with no behaviour |

The first task that implements this package deletes `placeholder.go` and `placeholder_test.go`, keeps `doc.go`,
and replaces the status row.
