# `pkg/sign`

DSSE envelopes, key sets, Ed25519 and ECDSA P-256 verification, Ed25519 signing.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.2 (S2) |
| May import (besides the standard library and approved libraries) | `pkg/canon`, `pkg/schema` |
| Imported by | Scan feed, bundles, exports, `ee` |
| Design | Design notes (private): conventions §5, ADR 0012 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../docs/dependency-rules.md)) |
| Status | **Verification subset implemented (prototype).** `ParseEnvelope`, `ParseKeySet` and `Verify` check DSSE v1.0 envelopes with pure Ed25519; tested against `testdata/conformance/sign/envelopes.jsonl`. ECDSA P-256 verification, signing and the `feed-root` certification check are not implemented |

The first task that implements this package deletes `placeholder.go` and `placeholder_test.go`, keeps `doc.go`,
and replaces the status row.
