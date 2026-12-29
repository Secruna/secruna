// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package bundle holds the Go types of secruna.bundle/v1, secruna.membership/v1 and secruna.keyset/v1, builds
// their canonical payloads, and verifies a signed bundle or membership document on a device. Control
// (publishing) and the device client (sync) both call it; neither re-implements a check.
//
// # Public API
//
// Bundle, Membership and KeySet are the documents; their schemas are bundle-v1, membership-v1 and keyset-v1 of
// pkg/schema. BuildBundle, BuildMembership and BuildKeySet return the RFC 8785 payload (pkg/canon) after the
// schema check; BuildBundle also enforces the limits of C.2 and the structure of C.5 check 6. Verify is the
// device verification of C.5 with the rejection values of its table and the key-set rotation of
// guard-runtime §14.5 step 6; Select is the stage selection of C.5.1.
//
// # Package location
//
// tech-stack §3.1 lists no bundle package, and policy-language Part C requires the device and the server
// to share these types and checks. A sub-package of pkg/policy keeps rule R3 (no internal/, net/http, os/exec)
// and adds no new root package.
//
// # Stated limits
//
// The package performs no I/O and reads no clock: fetching, storage and signing are the callers'. Signature
// checks are those of pkg/sign: a release build refuses key sets that list the marked test keys of the design
// examples. Check 8 validates the selected stage's documents as written, and their embedded tests run under the
// documents' own modes: an expectation of `enforced` is defined against those modes (policy-language A.8), so
// promoting a stage from observe to enforce does not invalidate its documents. The stage mode is applied when the
// effective policy is compiled, not here. The envelope text is limited to the base64 form of a 1 MiB payload and
// 64 KiB; the margin is a choice of this package.
//
// Design notes (private): policy-language Part C (C.1 to C.5.1); guard-runtime §14.5;
// ADR 0019;
// ADR 0012.
// Conformance vectors: testdata/conformance/bundle-verify.jsonl.
package bundle
