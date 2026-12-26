// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package event builds the records of the local event log, secruna.event/v1
// (guard-runtime §8.2 to §8.4; FR-3.16, FR-3.24, NFR-3.8).
//
// # Public API
//
// One constructor per event type of §8.3 (NewDecision, NewOutcome, NewApplied and so on; Types
// lists them) returns a Record, the Go type of schemas/event-v1.schema.json in pkg/schema, or
// ErrInvalid when a required payload member is absent. Seal appends a record to a chain of
// pkg/chain and returns the stored line; the hash leaves out the members hash and local (§8.2
// rule 1).
//
// Detail levels (§8.4): Split gives the level of the hashed part,
// min(log.detail, standard, max_upload_detail), and the level of the member local, which holds
// what the configured level adds beyond the hashed part (local.level) and is never uploaded.
//
// Redaction (point R2, guard-runtime §7): the constructors take the description of a tool
// call before redaction and redact it with the log form of pkg/secrets. Summary is cut to
// MaxSummary (512) characters and Args to 4,096 bytes; paths, hosts, cwd, repo.remote and
// reasons are redacted too.
//
// # Stated limits
//
// Redaction is the pattern-based redaction of pkg/secrets, so the limits of
// guard-classification §11 item 5 hold for every record: a secret without a known shape, or
// under a key name that does not suggest a credential, is not redacted. The package is pure: it
// reads no clock, no file and no environment, and generates no identifier. Writing lines to the
// daily files is the event log's (internal/guard/eventlog).
//
// Design notes (private): guard-runtime §7, §8.2, §8.3, §8.4;
// policy-language A.7; conventions §4;
// guard-classification §11;
// ADR 0014.
package event
