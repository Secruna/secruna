# `tools/gen`

Generators: rule documentation, schema copies, OpenAPI derived tables. Each generator is a sub-directory added by the task that needs it.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | — |
| Imported by | `make gen` |
| Design | Design notes (private): tech-stack §5, ADR 0018 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../docs/dependency-rules.md)) |
| Status | **Placeholder.** The repository bootstrap created this package with no behaviour |

The first task that implements this package deletes `placeholder.go` and `placeholder_test.go`, keeps `doc.go`,
and replaces the status row.
