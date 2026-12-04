# `cmd/secruna`

`main`: fast-path dispatch of `guard hook` before anything else is initialised, then the cobra root.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | `internal/cli`, `internal/guard/hook` |
| Imported by | — |
| Design | Design notes (private): tech-stack §3.1, §4, guard-runtime §2 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../docs/dependency-rules.md)) |
| Status | **Placeholder.** The repository bootstrap created this command with no behaviour |

The first task that implements this command replaces `main.go` and `main_test.go`, keeps `doc.go`, and
replaces the status row. Until then the command prints its version and exits with code 2 for anything else.
