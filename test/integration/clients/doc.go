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
//     recorded payloads otherwise. The suite registers native Cursor hooks with
//     failClosed and records postToolUseFailure permission denials. Imported Claude
//     registrations do not preserve onFailure.
//   - Codex: recorded payloads always (guard-runtime §22 row 6). The probe runs of codex-cli
//     0.172.0 are why a scripted "codex exec" cannot carry the scenarios: every exec run
//     reported permission_mode bypassPermissions (observed-behaviour §2.3), which makes the
//     session unattended (FR-3.11), so the interactive criterion-1 Ask cannot occur; user
//     hooks run in exec only with --dangerously-bypass-hook-trust (§2.5); and exec may end the
//     turn and kill a hook that has not answered yet (§3.1, b-x2). The spike did not try the
//     interactive Codex client under a script (x14: it did not render under the test
//     terminal). The payload shape is the one of observed-behaviour §2.5. On recorded
//     payloads the client outcome is modelled from the hook's answer, and the summary labels
//     it "client(modelled)".
//
// Ask resolves to the out-of-band grant on every client: none of the modes above is a
// native_prompt row of internal/guard/adapters/nativeprompt.yaml (SEC-28), so a native prompt
// fails the scenario (observed-behaviour §3.3: print mode reports an ask as a denial, the
// Cursor CLI does not enforce an imported ask, Codex runs the call).
//
// Interactive scenarios force the session with SECRUNA_TEST_SESSION=interactive and
// unattended ones set SECRUNA_UNATTENDED=1; both switches exist only in a build with the
// tag testkeys, which the suite builds. The suite has no non-test code; this file names
// the package for the layout check.
package clients
