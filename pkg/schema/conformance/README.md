# `pkg/schema/conformance`

Loader for the conformance vectors of `testdata/conformance/*.jsonl`: provenance header, common members, joined `parts`, `{HOME}`, `{home}`, `{W}` and `{FS}` placeholders. Called by the tests of this module and of the private platform repository.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | — |
| Imported by | tests of this module and of the private platform repository |
| Design | Design notes (private): guard-classification §9.1, ADR 0020 |
| Dependency rules | R3 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | Loader for root-level `*.jsonl` files. `TestLoadSamples` checks their provenance headers. `TestNestedProvenanceHeaders` checks nested `*.jsonl` files and all `*.json` files, except the recorded results in `policy-v1/cases/`, and lists the eleven that have no header yet. Other extensions are not covered (a known gap) |

Print the vector count of every file: `tools/go test ./pkg/schema/conformance/... -run TestLoadSamples -v`. Without `-v`, `go test` drops the output of a package that passes.
