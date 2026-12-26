// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package guardtest holds what the Guard acceptance suite (test/acceptance/guard) and the
// redaction marker test (internal/guard) share: the synthetic token and the search for it,
// the environment of a command without the caller's CI and Guard variables, and the baseline
// policy in a given mode. It starts no process and is imported only by tests.
//
// Design notes (private): guard-runtime §22 row "Redaction".
package guardtest
