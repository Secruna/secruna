# `testdata/conformance` — Conformance vectors

Language-neutral vectors (`*.jsonl`): classifier, redaction, policy evaluation, MCP identity, chain, signature base. Consumed by the tests of this module and of the private platform repository.

| | |
|---|---|
| Licence | Apache-2.0 |
| First release | Scan v0.1 (S1) |
| Design | Design notes (private): guard-classification §9, ADR 0020 |
| Status | Samples and imported vector sets. `pkg/schema/conformance.LoadAll` reads only root-level `*.jsonl` files. Nested `*.jsonl` files need a provenance header too, except the seven files of `canon/`, `fingerprint/`, `secrets/` and `sign/` that `TestNestedProvenanceHeaders` lists; their consumers need migration first. A `*.json` document carries the same record as its top-level member `provenance`, as `scopes.json` does, except the four files the same test lists and the recorded results in `policy-v1/cases/`. Other extensions are not checked |
