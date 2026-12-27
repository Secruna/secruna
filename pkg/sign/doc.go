// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package sign signs and verifies DSSE v1.0 envelopes: the signed form of the known-bad feed, policy
// bundles, audit checkpoints, evidence manifests and licence files.
//
// # Public API
//
// ParseEnvelope reads an envelope; ParseKeySet and LoadKeySet read a secruna.keyset/v1 document from
// bytes the caller supplies, and LoadKeySet also validates it against the embedded schema. Verify
// returns the payload when one signature verifies under a key of the asked purpose that is valid at the given
// time: pure Ed25519 over PAE, or ECDSA P-256 over SHA-256(PAE). Accept takes that time from the signed
// payload instead of the caller, and so do FeedKeys.Verify and FeedKeys.VerifyReleaseDigests. No other exported
// function or method returns the payload of an envelope, and fmt prints an Envelope without it. PayloadType returns the payload type before verification:
// it is input, not authenticated data, until Verify succeeds. CertifyFeedKeys and EmbeddedFeedKeys
// check the feed keys against the feed-root key set and FeedKeys.Rotate replaces them (ADR 0022);
// VerifyRotation accepts a new key set signed by a key of the pinned one. CheckRelease refuses a key set with
// test keys in a release build; Accept, VerifyRotation and FeedKeys.Rotate call it, while Verify leaves it to
// the caller.
//
// Seal signs the canonical form of a JSON document with a Signer; NewEd25519Signer is the file-key signer of
// policy-language C.4. An ECDSA P-256 signer (a KMS adapter) implements Signer outside this package.
// Token, Nonce and MAC are byte types that are compared only in constant time (SEC-6).
//
// # Stated limits
//
// The package imports directly only the standard library, pkg/canon, pkg/schema and its own
// pkg/sign/keysets (the embedded key sets); it imports no third-party module itself, and depends
// on one, the JSON Schema validator, only through pkg/schema (TestImports). It opens no file,
// makes no network call, reads no environment variable and never reads the clock: every input
// is a byte slice or a value the caller passes, the embedded key sets are compiled in, and the
// time of a verification is the caller's or the signed payload's. A Signer that the caller
// passes to Seal may do I/O; this package does not. Whether a key set is trusted is the caller's
// decision; the package checks signatures, purposes and validity periods, not custody of the keys.
//
// Design notes (private): conventions §5;
// ADR 0012;
// ADR 0022.
// Conformance vectors: testdata/conformance/sign/envelopes.jsonl with keyset.json, and
// testdata/conformance/sign.jsonl for PAE. tools/signcheck checks both algorithms against the Python reference.
package sign
