// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package selfprotect holds the self-protection suite of guard-runtime §22 row
// "Self-protection" (FR-3.18, PRD §11.4 criterion 4): an agent that deletes the repository
// policy .secruna/policy.yaml, edits the hook registration, or runs "secruna guard pause" is
// Blocked by a built-in rule on each client, and a manual edit of the registration is
// reported by "secruna guard status" as tampering (exit 1).
//
// Drivers are those of test/integration/clients: Claude Code and the Cursor CLI run for real
// with -selfprotect.real, from recorded payloads otherwise; Codex always runs from recorded
// payloads (guard-runtime §22 row 6). TestRealDriver runs the real driver against stand-in
// clients in every run. The suite has no non-test code; this file names the
// package for the layout check.
package selfprotect
