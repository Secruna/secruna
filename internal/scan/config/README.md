# `internal/scan/config`

Planned responsibility (tech-stack §3.1): loading and validation of `.secruna/scan.yaml` (`secruna.scan-config/v1`), including the base-commit rule on pull requests.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 (tech-stack §3.1, ADR 0010) |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | `pkg/schema`, `internal/scan/discover` (git index reader) |
| Imported by | `internal/scan/engine`, `internal/cli` |
| Design | Design notes (private): ADR 0021 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | **Partial.** `Parse` and `Load` read `.secruna/scan.yaml` or `--config FILE` (`--ignore-repo-config`), validate against the closed schema and return the keys Scan v0.1 uses; any fault is `config_invalid`. Not yet: suppressions, the base-commit rule of ADR 0021, wiring into the CLI |
