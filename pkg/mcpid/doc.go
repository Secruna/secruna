// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package mcpid is responsible for the following (tech-stack, repository
// layout).
//
// MCP server identity (launch_id), surface_hash, tool_hash.
//
// Status: launch_id (sl1), surface_hash (ss1) and tool_hash (st1) are implemented.
//
// # Conformance and algorithm versions
//
// The normative definition of sl1, ss1 and st1 is scan-engine §8 together with the Python
// reference docs/examples/mcpid/mcpid_ref.py and the vectors in
// testdata/conformance/mcpid/vectors.json. tools/gen/mcpid_ref.py holds no algorithm: it loads that
// reference and supplies the vector inputs. The CI job mcpid-conformance runs its check and the Go
// vector test over the one vector file, so that a difference between the two implementations fails
// the build; locally "make scan-conformance" and the unit tests do the same.
//
// A launch_id is stored in locks, policies and audit records, so its value must never move. Any
// change of the algorithm (normalisation, redaction predicate, launcher table, canonical object,
// URL rules or hash encoding) that changes one canonical form is a new algorithm version sl2,
// with its own prefix, vectors and migration; it is never a silent change of sl1. The same
// holds for ss1 and st1.
//
// Design notes (private): scan-engine §8.
package mcpid
