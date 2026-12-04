// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package sign signs and verifies DSSE v1.0 envelopes: the signed form of the known-bad feed, policy
// bundles, audit checkpoints, evidence manifests and licence files.
//
// # Public API
//
// ParseEnvelope reads an envelope; ParseKeySet and LoadKeySet read a secruna.keyset/v1 document. Verify
// returns the payload when one signature verifies under a key of the asked purpose that is valid at the given
// time: pure Ed25519 over PAE, or ECDSA P-256 over SHA-256(PAE). Accept takes that time from the signed
// payload instead of the caller. There is no other way to the payload. CertifyFeedKeys and EmbeddedFeedKeys
// check the feed keys against the feed-root key set (ADR 0022); VerifyRotation accepts a new key set signed
// by a key of the pinned one. CheckRelease refuses a key set with test keys in a release build.
//
// Seal signs the canonical form of a JSON document with a Signer; NewEd25519Signer is the file-key signer of
// policy-language C.4. An ECDSA P-256 signer (a KMS adapter) implements Signer outside this package.
// Token, Nonce and MAC are byte types that are compared only in constant time (SEC-6).
//
// # Stated limits
//
// The package imports the standard library, pkg/canon and pkg/schema and no third-party module; it performs no
// I/O and never reads the clock: the time of a
// verification is the caller's or the signed payload's. Whether a key set is trusted is the caller's
// decision; the package checks signatures, purposes and validity periods, not custody of the keys.
//
// Design notes (private): conventions §5;
// ADR 0012;
// ADR 0022.
// Conformance vectors: testdata/conformance/sign/envelopes.jsonl with keyset.json.
package sign
