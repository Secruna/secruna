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
| Status | **Implemented (prototype).** `Parse` reads one policy document; `Merge` builds the effective policy; `Check`, `Lint`, `RunTests` and `Validate` report errors, warnings and test results; `Evaluate` returns the decision record; `Compile`, `Encode` and `Decode` handle the compiled form that the hook reads; `Explanation` is the output of `guard explain`; `WeakeningSummary` compares two policies, without the structural kinds that `weakening.go` names. Client-native settings are compiled in `internal/guard/compile`. The stated limits are in `doc.go` |
