# `internal/platform/fslock`

Operating-system differences: file locks.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | — |
| Imported by | all `internal/*` |
| Design | Design notes (private): tech-stack §3.1, guard-runtime §8 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | Exclusive advisory lock with a bounded wait: `flock` on macOS and Linux (`fslock_unix.go`), `LockFileEx` on Windows (`fslock_windows.go`). The lock is not fair: under constant contention a waiter can run out of its budget |
