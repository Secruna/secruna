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
| Status | **Implemented (prototype).** `ParseEnvelope`, `ParseKeySet` and `LoadKeySet` read envelopes and key sets; `Verify` and `Accept` check DSSE v1.0 envelopes with pure Ed25519 and ECDSA P-256; `VerifyRotation` accepts a new key set signed by a pinned bundle key; `CertifyFeedKeys`, `EmbeddedFeedKeys` and the methods of `FeedKeys` certify (against `feed-root`), rotate and use the feed keys; `CheckRelease` refuses public test keys in a release build (`Accept`, `VerifyRotation` and `FeedKeys.Rotate` call it, `Verify` does not). `Seal` signs through the port `Signer`: `NewEd25519Signer` takes a raw key that the caller loaded, and an ECDSA P-256 signer is an adapter outside this package. Tested against `testdata/conformance/sign/envelopes.jsonl` and `testdata/conformance/sign.jsonl` (PAE), and against the Python reference in [`tools/signcheck`](../../tools/signcheck/README.md) |
