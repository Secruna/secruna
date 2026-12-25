// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Command bench is the gate of the CI job bench-scan and of `make bench`
// (run.sh runs both): it runs the built secruna binary five times on
// bench-10k (--scope repo), on bench-user (--scope user), with --version and
// on a repository of parser bombs, and fails when a median wall time exceeds
// its budget, the peak resident memory of a repository scan reaches 300 MB
// (NFR-1.1, NFR-0.16, SEC-12) or a bomb is not reported. It reads
// the per-stage output of BenchmarkScan10k and fails when a stage exceeds its
// budget (twice the M1 budget on CI) or is more than 20 % slower than the
// stored baseline of its platform (NFR-0.5). Every failure names the case or
// the stage. Absent, unreadable or incomplete input fails.
//
// Design: design notes, private: scan-engine §11.1-§11.3.
package main
