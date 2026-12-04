# `internal/scan/discover/gitindex`

Git index reader: tracked and untracked state without running `git`.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | — |
| Imported by | `internal/scan/discover` |
| Design | Design notes (private): scan-engine §2 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../../docs/dependency-rules.md)) |
| Status | Index versions 2 to 4, SHA-1 and SHA-256, git-directory location, fixture helper. Split indexes and sparse directory entries (§2.7 step 5) |
