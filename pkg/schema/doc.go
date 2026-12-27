// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package schema embeds the published JSON Schemas of schemas/ (copied into
// pkg/schema/schemas/ by tools/gen/schemacopy), validates documents against
// them with Validate, or with a Validator for many documents (draft 2020-12,
// offline: only the embedded schemas and the built-in metaschemas resolve), and
// holds the hand-written Go types of the scan result secruna.scan/v1 (Result,
// Finding, Diagnostic, NotAssessed).
//
// Validation errors name the JSON pointer and the keyword of each failing
// value and never the value itself (SEC-4). Configuration documents
// (scan-config, rule, baseline, lock) are closed schemas and refuse an unknown
// member (SEC-9); the scan result is an open record (conventions §6).
//
// A "format" of a schema (a calendar date, a time, a UUID) is enforced, except in
// policy-v1: the policy language v1 is frozen without it.
//
// Design notes (private): tech-stack §3.1, §5; conventions §6;
// scan-engine §5.1, §5.2, §13.8.
package schema
