# `internal/scan/parse/cicircleci`

Parser of CircleCI configuration files (`.circleci/config.yml` and the other YAML files below `.circleci`) into the
platform-neutral CI model.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.2 |
| May import (besides the standard library and approved libraries) | `internal/scan/parse`, `internal/scan/model` |
| Imported by | — (not yet called by the scan) |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../../docs/dependency-rules.md)) |
| Status | `Parse` produces `ci_pipeline`, `ci_job` and `ci_step` nodes ([`doc.go`](doc.go)). It reads the bytes of one file; orbs, their jobs, commands and executors, and continuation configurations are recorded as unresolved references and never opened or fetched |
