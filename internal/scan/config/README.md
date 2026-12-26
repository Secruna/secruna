# `internal/scan/config`

Responsibility (tech-stack §3.1): loading and validation of `.secruna/scan.yaml` (`secruna.scan-config/v1`), including the base-commit rule on pull requests.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 (tech-stack §3.1, ADR 0010) |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | `pkg/schema`, `internal/scan/parse` (YAML parser and its limits). The design grants `internal/scan/discover` (git index reader), which is not used, and does not grant `internal/scan/parse`; recorded here until it is decided |
| Imported by | `internal/cli`; tech-stack §3.1 also grants `internal/scan/engine`, which does not import it |
| Design | Design notes (private): scan-engine §3.3, §4.12, §10.6; ADR 0021 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | **Partial.** Used by `secruna scan`: `Parse` and `Load` read `.secruna/scan.yaml` or `--config FILE` (`--ignore-repo-config` skips the repository file), validate against the closed schema and return its keys; any fault is `config_invalid`, also a `baseline` or `lock.path` outside the unit. `LoadPRBase` reads the base-commit copies of a pull request, `--pr-base-dir DIR` ([`prbase.go`](prbase.go)). `suppress` is validated here, not kept, and applied by `internal/scan/baseline`. `internal/cli` applies `rules`, `walk.exclude_paths` and `walk.max_file_bytes`. Read but not applied yet: `fail_on`, `walk.max_depth`, `trusted_hosts`, `trusted_marketplaces`, `readonly_servers`, `trusted_helpers`, `accept_tag_pinning_for`, `gha`, `baseline`, `lock` |
