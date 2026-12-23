# `pkg/schema`

Go types and the embedded JSON Schemas (`schemas/*.json`); validation helpers.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | `github.com/santhosh-tekuri/jsonschema/v6` |
| Imported by | everything |
| Design | Design notes (private): tech-stack §3.1, §5, conventions §6, scan-engine §5 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../docs/dependency-rules.md)) |
| Status | **Prototype.** `Validate(name, doc)`, and `NewValidator(name)` for many documents, for every schema of `schemas/`; the result types `Result`, `Finding`, `Diagnostic`, `NotAssessed`. The embedded copies in `schemas/` are written by `go run ./tools/gen/schemacopy` |
