// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package canon produces RFC 8785 (JSON Canonicalization Scheme) bytes, the basis of every
// hash and signature in the product.
//
// Transform canonicalises JSON text; Marshal canonicalises a Go value. Both reject duplicate
// member names, invalid UTF-8, lone surrogates, NaN and Infinity, and return no bytes with an
// error. NFC normalisation is the caller's job and is not done here. The package uses the
// standard library only.
//
// Design notes (private): conventions §4; tech-stack §2.2, §3.1.
// Conformance vectors: testdata/conformance/canon/vectors.jsonl.
package canon
