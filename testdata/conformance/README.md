# `testdata/conformance` — Conformance vectors

Language-neutral vectors (`*.jsonl`): classifier, redaction, policy evaluation, MCP identity, chain, signature base. Consumed by the tests of this module and of the private platform repository.

| | |
|---|---|
| Licence | Apache-2.0 |
| First release | Scan v0.1 (S1) |
| Design | Design notes (private): guard-classification §9, ADR 0020 |
| Status | Samples and imported vector sets. `pkg/schema/conformance.LoadAll` reads only root-level `*.jsonl` files. Its provenance gate excludes nested files and other extensions. The `canon/`, `fingerprint/`, `secrets/` and `sign/` JSON Lines sets include files without headers; their consumers need migration before a recursive gate can pass. `classify/parse.jsonl` already has a header. JSON documents such as `mcpid/vectors.json` use area-specific formats |
