// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package versions detects client versions for --detect-versions; of the
// Scan packages it is the only one that imports os/exec. It runs
// "<client> --version" for a fixed list of programs, each resolved through
// PATH to an absolute path once, with a 2-second timeout, without a shell
// and with an environment reduced to PATH and HOME (USERPROFILE and
// SystemRoot on Windows). A program found inside a scanned root or in a
// location writable by a user other than the current user or root is not
// run; a relative or empty PATH entry is skipped with a refusal (SEC-13).
//
// Design notes (private): scan-engine §1.3; FR-1.7, FR-1.20.
package versions
