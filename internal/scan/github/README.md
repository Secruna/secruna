# `internal/scan/github`

Organisation mode over the GitHub API.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.2 (S2) |
| May import (besides the standard library and approved libraries) | `internal/scan/discover`, `discover/gitindex`, `pkg/schema` |
| Imported by | `internal/scan/engine` |
| Design | Design notes (private): scan-engine §2, github-actions notes |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | **Prototype.** The read-only client (`client.go`, `ratelimit.go`, `token.go`), the scan of an organisation (`Client.Scan` in `scan.go`) and its state file (`resume.go`) exist; no command calls them yet, so the binary contacts no GitHub host |

The client is built with `New(Config)`. The token is read from the environment variable named by `Config.TokenEnv`
(default `GITHUB_TOKEN`) and from nowhere else; the configuration has no field for its value. Tests reach the replay
server `ghsim` through `Config.Transport`, without a socket, and inject the clock through `Config.Now` and
`Config.Sleep`.

`Client.Scan` holds the files of one repository in memory at a time and hands them to `Options.Pipeline`, which the
scan engine provides (`engine.GitHubPipeline`; this package does not import the engine). A few limits to know:

- The state file records the SHA of the tree of the default branch, not that of its commit. A commit that changes no
  file does not cause a new scan.
- A script or local action that a configuration file names is known only after that file is parsed. Each one is
  fetched with a request of its own, once per repository, in addition to the batches of the candidate files.
- A symbolic link is not resolved, and the files of a submodule are not read. Where a scan looks for configuration,
  each is listed as not assessed (`input_unparsed`) with its path.
