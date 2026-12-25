# `internal/platform/paths`

Operating-system differences: directories and configuration roots.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | — |
| Imported by | all `internal/*` |
| Design | Design notes (private): scan-engine §2.4, conventions §7 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | Implemented: `Resolver` from an injected `Env` (`New`) or the process (`FromProcess`); the seven roots of scan-engine §2.4, `env_root_missing` and `permission_denied`, logical paths of §5.3. Only `process.go` reads the environment |
