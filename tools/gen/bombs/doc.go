// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package bombs generates the parser-bomb inputs of
// testdata/fixtures/parse-bombs that are too large, or not text, to be
// committed: the test of internal/scan/parse builds them at test time. Every
// input is a pure function of its name, so that a run is reproducible.
//
// Design notes (private): scan-engine §13.4 and §3.2.
package bombs
