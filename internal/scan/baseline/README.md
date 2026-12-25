# `internal/scan/baseline`

Suppressions, baselines, comparison.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | — |
| Imported by | `internal/scan/engine` |
| Design | Design notes (private): scan-engine §7 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | **Implemented:** suppressions (`suppress.go`), baselines (`baseline.go`), comparison with a previous result (`compare.go`), and reading, writing and verifying `secruna.lock` (`lock.go`). Not yet wired into the scan command: the unit map of a renamed repository (`ParseUnitMap`), the `baseline:` key of the scan configuration, and the lock file |

`placeholder.go` and `placeholder_test.go` hold only the smoke test of the import path.
