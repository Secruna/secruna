// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Command catalogue copies the rule summary table of
// testdata/catalogue/source.md §5 into testdata/catalogue/rules.tsv,
// which the catalogue completeness test of internal/scan/rules reads. With
// -check it writes nothing and fails when the copy differs from the
// document. Run it from the repository root:
//
//	go run ./tools/gen/catalogue [-check]
//
// Exit codes: 0 written or equal, 1 the copy differs, 2 refused or could not
// run.
//
// Design: testdata/catalogue/source.md §5.
package main
