// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package dettest is the determinism harness that every detector test calls
// (scan-engine §4.8, NFR-0.10): it runs a detector twice on one input and
// once more with the node slices shuffled and re-sorted by their index, and
// requires byte-identical output sorted by (location path, start line,
// pointer, evidence JSON). It is imported only by tests.
//
// Design notes (private): scan-engine §4.8.
package dettest
