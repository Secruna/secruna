// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package codex is the Codex adapter of Guard: client payload to Action, and outcome to
// client response (tech-stack, repository layout).
//
// It implements guard-runtime §4.3 and the general rules of §4:
//
//   - Decode reads, per event (PreToolUse, PostToolUse, SessionStart), the members of "Fields
//     read" and no other; of the tool_response of PostToolUse only its JSON type and an integer
//     exit_code/exitCode or a boolean isError member, giving success, failure or unknown.
//   - Payload.Action normalises a tool event with pkg/action: the Codex rows of
//     pkg/action/clientmap.yaml (guard-classification §3.3), the apply_patch paths of
//     assumption CA1 resolved against cwd, and the MCP server name of §3.4 (the longest
//     configured server name first, then the first "__").
//   - Render never answers permissionDecision "ask": Codex has no native Ask in hooks. A
//     non-blocking outcome writes nothing, a blocking one a JSON deny, fail_closed exits 2.
//
// The package has no state and does no I/O besides that of pkg/action. The message texts of
// §3.2, Ask resolution, the log records and the session mode belong to internal/guard/hook.
//
// Design notes (private): guard-runtime §4.3; guard-classification
// §3.3, §3.4; codex notes.
package codex
