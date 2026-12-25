// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package enginetest holds the in-memory user file system that the tests of
// internal/scan/engine and internal/cli pass to engine.Scan, so that a user
// unit of any operating system can be scanned on any runner. It is imported
// only by tests.
//
// Design notes (private): scan-engine §2.4, §13.1.
package enginetest
