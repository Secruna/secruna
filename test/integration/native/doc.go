// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package native holds the native-settings suite of policy-language B.14 row 7 (FR-3.27):
// each native mapping N1-N23 of B.6 that applies to a client is effective with the Guard hook
// registration removed, so that the client itself refuses a denied path, command or MCP
// server; N9-N10 are checked with "codex execpolicy check"; a mapping that no real client can
// verify is listed with the reason and must be marked in the compile report notes.
//
// Every run compiles each mapping with internal/guard/compile and checks the native entry. With
// -native.real, Claude Code and the Cursor CLI run for real with the compiled native settings,
// no Guard hook, a recorder hook that only logs the call and answers nothing, and the probe's
// MCP configuration; where the native file is the recorder's settings file, the recorder is
// merged into it (TestProbeFiles checks that neither overwrites the other). Each probe has a
// control run with empty native settings, in which the call must take effect; TestProbeClients
// runs the probes against stand-in clients that break one assumption each. codex must be on PATH.
// The suite has no non-test code; this file names the package for the layout check.
package native
