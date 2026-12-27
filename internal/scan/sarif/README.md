# `internal/scan/sarif`

SARIF renderer.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | `pkg/schema`, `pkg/secrets` |
| Imported by | `internal/cli` |
| Design | Design notes (private): scan-engine §6 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | **Implemented:** the mapping (`sarif.go`, `types.go`), the code-scanning limits (`limits.go`) and one file per run (`split.go`), used by `secruna scan --output sarif`. The command does not pass rule metadata (`Options.Rules`) yet, so a rule is described from its first finding |
