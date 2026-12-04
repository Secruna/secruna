# `internal/scan/rules`

Rule loading (YAML), Go detectors, rule metadata.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | `pkg/schema`, `pkg/classify`, `pkg/secrets`, `pkg/mcpid`, `rules` (the embedded built-in rule files and data lists), `internal/scan/model`, `internal/scan/hostclass`, `go.yaml.in/yaml/v3` |
| Imported by | `internal/scan/engine`, `internal/scan/parse`, `internal/cli`, `internal/scan/rules/ruletest`, `internal/scan/rules/dettest` |
| Design | Design notes (private): scan-engine §4, ADR 0011 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | `Parse` converts a rule file from YAML to JSON, validates it against `secruna.rule/v1` through `pkg/schema` and decodes it into `Rule`; `Catalogue` loads the embedded `rules/SCN-*.yaml` lazily behind `sync.Once`. Omitted members keep their absent value; the schema defaults are read through the `*OrDefault` accessors. Also holds the evaluator, operators, data lists and the Go detectors |
