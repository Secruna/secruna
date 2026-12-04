# `internal/guard/compile/runtimecache`

Local policy inputs, effective policy compilation and the compiled policy cache, extracted from `compile` so that
the hook runtime does not import native-configuration discovery.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Guard v0.1 (G1) |
| May import (besides the standard library and approved libraries) | `pkg/policy`, `pkg/policy/gen`, `pkg/action`, `pkg/schema`, `internal/platform/fslock` |
| Imported by | `internal/guard/hook`, `internal/guard/compile` (compatibility aliases) |
| Design | Design notes (private): guard-runtime §2.3, policy-language C.6 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../../docs/dependency-rules.md)) |
| Status | Effective policy compilation and the compiled policy cache; cache regression tests in `cache_test.go`. Native settings generation and Scan discovery stay in the parent package |
