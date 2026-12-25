# `testdata/conformance` — Conformance vectors

Language-neutral vectors (`*.jsonl`): classifier, redaction, policy evaluation, MCP identity, chain, signature base. Consumed by the tests of this module and of the private platform repository.

| | |
|---|---|
| Licence | Apache-2.0 |
| First release | Scan v0.1 (S1) |
| Design | Design notes (private): guard-classification §9, ADR 0020 |
| Status | Samples and imported vector sets. `pkg/schema/conformance.LoadAll` reads only root-level `*.jsonl` files. Nested `*.jsonl` files need a provenance header too, except the seven files of `canon/`, `fingerprint/`, `secrets/` and `sign/` that `TestNestedProvenanceHeaders` lists; their consumers need migration first. Other extensions are not checked. JSON documents such as `mcpid/vectors.json` use area-specific formats |
