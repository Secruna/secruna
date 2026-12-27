// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package sarif is responsible for the following (tech-stack, repository
// layout).
//
// SARIF renderer. Render and Files map a scan result to SARIF 2.1.0: one run
// per unit, with rules, results, fingerprints, suppressions, diagnostics and
// coverage. They return bytes and write nothing. An unknown severity, a
// malformed fingerprint or a finding path that is not unit-relative is an error.
// The GitHub code-scanning limits (limits.go), which drop results over 5,000 per
// run with a warning, and one file per run (split.go) are applied here too.
//
// Design notes (private): scan-engine §6.
package sarif
