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
| Status | Implemented: the scan of repository and user units (`pipeline.go`), staged content (`staged.go`), repositories of organisation mode (`github.go`), severity, combined findings, finding construction and fingerprints |
