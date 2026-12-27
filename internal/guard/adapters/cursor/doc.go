// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package cursor is the Cursor adapter of Guard: client payload to Action, and outcome to client
// response (tech-stack, repository layout).
//
// It implements guard-runtime §4.2 and guard-classification §3.2:
//
//   - Decode reads, per event, the members of "Input fields used", on the post-execution events
//     also those of the input check (§4 general rule 7), and no other; user_email, model,
//     model_id, model_params and transcript_path are never decoded. beforeReadFile is read by a
//     streaming skim parser that discards content without buffering it (§2.2 step 2).
//   - Payload.Action normalises a tool event with pkg/action: the Cursor rows of
//     pkg/action/clientmap.yaml, the file_path, target_file, path key order of file tools and the
//     server identity rule of §3.4.
//   - CallKey, Run, Deferrable and Followed implement the first-event rule of §4.2 (decision
//     W5-39): the first event Guard receives for a call decides and records; a later event
//     replays.
//   - Render writes every row of "Outputs of the four permission events": always one JSON
//     object, {"permission":"allow"} for every non-blocking outcome in every mode.
//
// The package has no state and does no I/O besides reading its input and that of pkg/action.
// The record store, the message texts, the log records, the session record file and the Ask
// resolution belong to internal/guard/hook.
//
// Design notes (private): guard-runtime §4; cursor notes.
package cursor
