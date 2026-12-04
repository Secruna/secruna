// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package clients holds the client-compatibility suite of guard-runtime §22 row
// "A real client blocks when the binary is missing or crashes": the PRD §11.4 criterion 1
// and criterion 3 scenarios, with the baseline template in enforce, per client.
//
// Which client runs for real and which from recorded payloads (observed-behaviour
// and guard-runtime §22 row 6):
//
//   - Claude Code: real client, scripted "claude -p", when the run passes -clients.real;
//     recorded payloads otherwise.
//   - Cursor CLI: real client, scripted "cursor-agent -p", when the run passes -clients.real;
//     recorded payloads otherwise. The Cursor CLI runs only the imported Claude Code
//     registration of the project (observed-behaviour Question 1), so that is what the
//     suite registers.
//   - Codex: recorded payloads always (guard-runtime §22 row 6). The payload shape is
//     the one of observed-behaviour §2.5.
//
// Interactive scenarios force the session with SECRUNA_TEST_SESSION=interactive and
// unattended ones set SECRUNA_UNATTENDED=1; both switches exist only in a build with the
// tag testkeys, which the suite builds. The suite has no non-test code; this file names
// the package for the layout check.
package clients
