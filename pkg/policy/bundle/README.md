# `pkg/policy/bundle`

Types of `secruna.bundle/v1`, `secruna.membership/v1` and `secruna.keyset/v1`; canonical payloads; device verification of signed bundles and membership documents; stage selection.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Control beta |
| May import (besides the standard library and approved libraries) | `pkg/canon`, `pkg/schema`, `pkg/sign`, `pkg/policy` |
| Imported by | `internal/controlclient` (device sync) |
| Design | Design notes (private): policy-language Part C, guard-runtime §14.5, ADR 0019 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | **Prototype.** `Verify` performs the eight checks of C.5 and the key-set rotation check; `Select` the stage selection of C.5.1; `Build*` the canonical payloads with the limits of C.2. Vectors: `testdata/conformance/bundle-verify.jsonl` |
