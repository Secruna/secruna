# `pkg/policy`

Parse, validate, lint, merge, evaluate and explain `secruna.policy/v1`; the decision record.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Guard v0.1 (G1) |
| May import (besides the standard library and approved libraries) | `pkg/schema`, `pkg/action` |
| Imported by | Guard |
| Design | Design notes (private): policy-language Part A, ADR 0002 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../docs/dependency-rules.md)) |
| Status | **Document reader implemented (prototype).** `Parse` reads one policy document (YAML 1.2 core schema or JSON, at most 1 MiB, 256 KiB for Control documents), refuses duplicate keys and custom tags, validates against `secruna.policy/v1` and returns the model of `model.go`; `Document.Position` gives line and column per key; messages carry POL-E001, POL-E002 and POL-E003. Semantic checks, merge, evaluation and the decision record are not implemented |
