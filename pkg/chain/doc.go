// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package chain constructs and verifies the hash chain of the local event log and of the audit
// log: one construction for both (conventions §4.1).
//
//	hash          = "sha256:" + hex(SHA-256(JCS(record without "hash", excluded and detached members)))
//	stored record = record + {"hash": hash}
//	genesis       = "sha256:" + 64 zeros, the prev_hash of the first record; seq starts at 1
//
// # Public API
//
// A Spec declares the members that the hash input leaves out: excluded members (EventLog excludes
// local, guard-runtime §8.2 rule 1) and at most one detached member represented by its digest
// (AuditLog detaches payload as payload_sha256, ADR 0005 decision 2).
//
// Appender (NewAppender) builds a chain one record at a time. Verifier (NewVerifier) checks one
// record at a time, so that a caller verifies a file of any size: it recomputes every hash,
// compares every prev_hash with the previous hash, checks that seq increases by exactly 1, checks
// a present detached member against its digest and reports an absent one as erased. It starts
// from GenesisLink, or from the tombstone or anchor of a pruned prefix, and reports the first
// failing seq with a Reason, the number of the record and the record's own seq. A record longer
// than MaxRecordBytes is refused; a caller with a smaller limit enforces it itself. A Verifier
// that has verified no record reports ErrNoRecords rather than an intact chain; whether an empty
// remainder after a tombstone is acceptable is the caller's decision.
//
// # Stated limits
//
// Truncation at the tail is not detectable from the chain alone (conventions §4.1); the
// caller compares the head with a checkpoint or a manifest. A chain shows that records were not
// changed after they were hashed, not that they were true when written. Files, locks,
// rotation and the NFC normalisation of strings are the caller's.
//
// Design notes (private): conventions §4.1; guard-runtime §8.2;
// ADR 0005.
package chain
