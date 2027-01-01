# `internal/guard/eventlog`

Local event log: append with lock, rotation, retention.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Guard v0.1 (G1) |
| May import (besides the standard library and approved libraries) | `pkg/event`, `pkg/chain`, `internal/platform/fslock` |
| Imported by | `internal/guard/hook`, `internal/controlclient`, `internal/guard/report` |
| Design | Design notes (private): guard-runtime §8 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | Append (`eventlog.go`, `prepare.go`, `stage.go`, `prealloc_*.go`, `hold_*.go`), records that wait for the lock (`spool.go`), recovery (`recover.go`), retention (`retention.go`), verification (`verify.go`) and reading for the upload (`read.go`). Retention does not keep files whose records are not uploaded yet |
