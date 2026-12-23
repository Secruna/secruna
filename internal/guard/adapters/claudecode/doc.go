// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package claudecode is the Claude Code adapter of Guard: client payload to Action, and
// outcome to client response (tech-stack, repository layout).
//
// It implements guard-runtime §4.1 and the general rules of §4:
//
//   - Decode reads, per event, the members of "Input fields used" and no other, and recognises
//     the payload of another client that runs a Claude Code registration: Cursor (§4.2 rule 6
//     and "Third-party import") and GitHub Copilot (policy-language B.13 item 5). For Copilot it
//     only returns the handling Unsupported; the one guard.error per session is not written yet.
//     A ConfigChange always asks for the tamper check.
//   - Payload.Action normalises a tool event with pkg/action: the Claude Code rows of
//     pkg/action/clientmap.yaml (guard-classification §3.1) and the server-name rule of §3.4.
//   - Render writes the form of every row of "Outputs of PreToolUse", and nothing for a
//     post-execution or lifecycle event. The reason text is the caller's: Render fails closed on
//     an empty one or one over MaxMessage characters, and does not build or check its wording.
//
// The package has no state and does no I/O besides that of pkg/action (path and repository
// look-ups). The message texts of §3.2, the log records, the session mode, the tamper check
// and the hand-over to the Cursor adapter belong to internal/guard/hook.
//
// Design notes (private): guard-runtime §4; claude-code notes.
package claudecode
