// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Command ruledocs writes one Markdown page per built-in Scan rule under
// docs/scan/rules/SCN-nnn.md, the index docs/scan/rules/README.md and the
// page "What Scan cannot see" docs/scan/limits.md (NFR-1.6). Every page is
// generated from its sources: the embedded rule files, the first
// true-positive fixture of each rule, the fixed block
// internal/scan/report/limits.md and the discovery table. The pages are
// never edited by hand (rule R10). Run it from the repository root:
//
//	go run ./tools/gen/ruledocs
//
// Exit codes: 0 written, 2 refused or could not run.
//
// Design notes (private): tech-stack §5; scan-engine
// §4.2 and §6.2.
package main
