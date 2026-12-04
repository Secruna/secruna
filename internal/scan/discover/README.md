# `internal/scan/discover`

Which files to read per operating system, scope and repository.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | `internal/platform/paths` |
| Imported by | `internal/scan/engine` |
| Design | Design notes (private): scan-engine §2 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | Units, unit ids and scopes (§2.1); candidate table with one row, `<repo>/.mcp.json`. No walk yet |
