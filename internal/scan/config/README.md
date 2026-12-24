# `internal/scan/config`

Responsibility (tech-stack §3.1): loading and validation of `.secruna/scan.yaml` (`secruna.scan-config/v1`), including the base-commit rule on pull requests.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 (tech-stack §3.1, ADR 0010) |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | `pkg/schema`, `internal/scan/discover` (git index reader; not used). Not granted by the design, recorded here until it is decided: `internal/scan/parse` (YAML parser and its limits) |
| Imported by | `internal/cli`; tech-stack §3.1 also grants `internal/scan/engine`, which does not import it |
| Design | Design notes (private): scan-engine §3.3, §4.12, §10.6; ADR 0021 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | Implemented and used by `secruna scan`: `Load` and `Parse` read `.secruna/scan.yaml` or `--config FILE` (`--ignore-repo-config` skips the repository file) and validate it against the closed schema; any fault is `config_invalid`. `LoadPRBase` reads the base-commit copies of `--pr-base-dir DIR` ([`prbase.go`](prbase.go)). The keys of the schema that `Config` does not list are validated and not kept |
