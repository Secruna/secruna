# `internal/guard/apply`

Install, update and remove hooks and settings atomically, with backups.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Guard v0.1 (G1) |
| May import (besides the standard library and approved libraries) | `internal/guard/compile`, `internal/platform/*` |
| Imported by | `internal/cli` |
| Design | Design notes (private): guard-runtime §11 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | JSON and JSONC merge (`mergejson.go`, `marker.go`); the apply transaction (`apply.go`), backups, atomic writes and rollback (`backup.go`), the manifest `secruna.applied/v1` (`manifest.go`) and the dry-run diff (`dryrun.go`); Claude Code only. Verification records `not_verifiable` until `guard doctor` exists |

