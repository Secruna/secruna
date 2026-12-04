// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package mcpid is responsible for the following (tech-stack, repository
// layout).
//
// MCP server identity (launch_id), surface_hash, tool_hash.
//
// Status: launch_id (sl1) is implemented; surface_hash (ss1) and tool_hash (st1) arrive with Scan
// v0.2.
//
// # Conformance and algorithm versions
//
// The normative definition of sl1 is scan-engine §8.2 together with the Python reference
// tools/gen/mcpid_ref.py and the vectors in testdata/conformance/mcpid/vectors.json. The CI job
// mcpid-conformance runs the Python reference and the Go vector test over that one file, so that a
// difference between the two implementations fails the build.
//
// A launch_id is stored in locks, policies and audit records, so its value must never move. Any
// change of the algorithm (normalisation, redaction predicate, launcher table, canonical object,
// URL rules or hash encoding) that changes one canonical form is a new algorithm version sl2,
// with its own prefix, vectors and migration; it is never a silent change of sl1. The same
// holds for ss1 and st1.
//
// Design notes (private): scan-engine §8.
package mcpid
