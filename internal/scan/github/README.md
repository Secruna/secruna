# `internal/scan/github`

Organisation mode over the GitHub API.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.2 (S2) |
| May import (besides the standard library and approved libraries) | — |
| Imported by | `internal/scan/engine` |
| Design | Design notes (private): scan-engine §2, github-actions notes |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | **Prototype.** The read-only client exists (`client.go`, `ratelimit.go`, `token.go`); nothing calls it yet, so the binary contacts no GitHub host |

The client is built with `New(Config)`. The token is read from the environment variable named by `Config.TokenEnv`
(default `GITHUB_TOKEN`) and from nowhere else; the configuration has no field for its value. Tests reach the replay
server `ghsim` through `Config.Transport`, without a socket, and inject the clock through `Config.Now` and
`Config.Sleep`.
