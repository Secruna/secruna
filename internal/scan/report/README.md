# `internal/scan/report`

Renderers: text, Markdown, JSON, PDF data, upload projection.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | `pkg/schema` |
| Imported by | `internal/cli` |
| Design | Design notes (private): scan-engine §5.2, §5.7, §6, §9, §10.5 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | **Implemented:** result assembly and order (`result.go`, `deterministic.go`), merge (`merge.go`), JSON, Markdown, table, HTML, Code Quality, JUnit, PDF data and upload projection, and the one write path for scan output (`safewriter.go`). `internal/cli` renders with `RenderJSON` and writes through `SafeWriter`. Not called by the binary: `WriteJSON`, `ExitCode` and `WriteEmitPolicy` (there is no `--emit-policy` flag yet). It also imports `internal/scan/model`, `pkg/classify`, `pkg/policy` and `pkg/secrets`, which the import row above does not list yet |
