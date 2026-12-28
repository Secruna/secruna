# `internal/scan/parse/cibitbucket`

Parser of `bitbucket-pipelines.yml` into the platform-neutral CI model.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.2 |
| May import (besides the standard library and approved libraries) | `internal/scan/parse`, `internal/scan/model` |
| Imported by | `internal/scan/rules/ruletest` (not yet called by the scan) |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../../docs/dependency-rules.md)) |
| Status | `Parse` produces `ci_pipeline`, `ci_job` and `ci_step` nodes ([`doc.go`](doc.go)). Pipes, images, services and imported pipelines are recorded as unresolved references; the package opens no file and fetches nothing |
