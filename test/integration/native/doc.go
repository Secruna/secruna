// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package native holds the native-settings suite of policy-language B.14 row 7 (FR-3.27):
// each native mapping N1-N23 of B.6 that applies to a client is effective with the Guard hook
// registration removed, so that the client itself refuses a denied path, command or MCP
// server; N9-N10 are checked with "codex execpolicy check"; a mapping that no real client can
// verify is listed with the reason and must be marked in the compile report notes.
//
// Every run compiles each mapping with internal/guard/compile and checks the native entry. With
// -native.real, Claude Code and the Cursor CLI run for real against the native settings alone,
// and codex must be on PATH. The suite has no non-test code; this file names the package for
// the layout check.
package native
