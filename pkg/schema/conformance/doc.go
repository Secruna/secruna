// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package conformance loads the language-neutral conformance vectors of
// testdata/conformance/*.jsonl (guard-classification
// §9.1) for the tests of this module and of the private platform repository.
//
// A file is JSON Lines, UTF-8. Line 1 is the provenance header record of ADR
// 0020 decision 2:
//
//	{"provenance": {"origin": "<specification section>", "date": "YYYY-MM-DD",
//	 "reviewed_for_client_names": true, "reviewed_for_confidential_content": true}}
//
// Every further line is one vector with "id" (unique in the file), "origin"
// ("v1", imported from the earlier classifier, or "new") and, for imported vectors, "status" with "legacy" and
// "why" when the status is "changed". A secret-shaped value is stored only as
// "parts" and presented to tests joined ([Vector.Joined]). The placeholders
// {HOME}, {home}, {W} and {FS} are substituted in every string and object key
// before a test sees it. {home} is the case-folded Home, the form of an
// expected path after normalisation; the loader computes it with
// strings.ToLower, and must use NormalisePath's fold once that exists.
// Absolute home paths identify a person, so the vectors carry placeholders
// instead.
// Anything malformed fails the load; a file without a valid header fails by
// name.
//
// Location: the design documents name no package for the
// loader. It lives in pkg/schema/conformance because the Control server
// (platform repository) imports only pkg/... of this module, and pkg/schema
// already owns schema validation helpers. The package is pure (rule R3): it
// reads through an fs.FS that the caller supplies, so a test of either
// repository passes os.DirFS of its path to testdata/conformance.
//
// Design notes (private): guard-classification §8.2, §9.1;
// ADR 0020 decision 2.
package conformance
