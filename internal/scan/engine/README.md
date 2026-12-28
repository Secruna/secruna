# `internal/scan/engine`

Orchestration, determinism, finding construction and fingerprints.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | `internal/platform/paths`, `internal/scan/discover`, `discover/gitindex`, `github`, `model`, `parse`, `rules`, `versions`, `pkg/canon`, `pkg/mcpid`, `pkg/schema`, `pkg/secrets`, `rules` (the embedded built-in rule files) |
| Imported by | `internal/cli`, `internal/mcpserver` |
| Design | Design notes (private): scan-engine §1, §2.10, §5 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | **Implemented:** the scan of repository and user units (`Scan`, `pipeline.go`, `pool.go`), the scan of staged content (`staged.go`), severity, combined findings, finding construction and fingerprints, and the stages of organisation mode over one repository in memory (`GitHubPipeline`, `github.go`). No command starts organisation mode yet |
