# `pkg/action`

The normalised Action and its fingerprint.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Guard v0.1 (G1) |
| May import (besides the standard library and approved libraries) | `pkg/canon`, `pkg/schema` |
| Imported by | `pkg/policy`, Guard adapters, `ee` |
| Design | Design notes (private): guard-classification §2, conventions §4.2 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../docs/dependency-rules.md)) |
| Status | **Prototype.** `Action` (the record type of `pkg/schema`), `Encode`, `Decode` and `Validate` against `action-v1` and the presence rules of guard-classification §2.1, `InputSHA256`, the version-1 `Fingerprint`, `ContentMembers` and `WithoutContent`. Payload mapping, path normalisation, repository identity and fingerprint version 2 are not implemented |
