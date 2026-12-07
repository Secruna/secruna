# `internal/scan/github/ghsim`

Replay server that stands in for the GitHub API in tests.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.2 (S2) |
| May import (besides the standard library and approved libraries) | — |
| Imported by | tests of `internal/scan/github` |
| Design | Design notes (private): scan-engine §2.10, §11.3, §13 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../../docs/dependency-rules.md)) |
| Status | **Prototype.** `Bench300` gives the 300-repository organisation; `FixtureFiles` reads the rule fixtures as catalogue files |

Use it with `httptest.NewServer(srv)` or call `srv.ServeHTTP` directly. Time never passes on its own: every request
advances the shared `Clock` by the configured latency, and the client under test advances it to wait.
