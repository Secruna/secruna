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
// testdata/conformance/mcpid/vectors.json. tools/gen/mcpid_ref.py holds no algorithm and no second
// list of vectors: it loads that reference, takes its vector inputs, and also draws the entries of
// testdata/conformance/mcpid/random.json from a fixed seed. The CI job mcpid-conformance runs its
// check and the Go vector test over both files, so that a difference between the two
// implementations on one of these vectors fails the build; locally "make scan-conformance" and the
// unit tests do the same.
//
// This package differs from the reference on these launch entries. The random entries do not cover
// them, so another seed or a larger count can meet one:
//   - a credential in a URL that is not parsed, or in a KEY=URL, option, package or executable
//     token, is redacted; the reference keeps it;
//   - ".." directly after <workspace> or <home> is kept; the reference drops it;
//   - "[" without "]" in a URL authority leaves the URL unparsed; the reference reads an empty host;
//   - the operand of a PyPI == or === that is not a version keeps its operator; the reference drops it;
//   - combined short docker options are read as pflag reads them, leading booleans first; the
//     reference takes everything after the first letter as its value;
//   - an empty docker image argument gives a package coordinate; the reference gives none;
//   - a scoped npm name without "/" gives an identity where the reference raises IndexError.
//
// A launch_id is stored in locks, policies and audit records, so its value must never move. Any
// change of the algorithm (normalisation, redaction predicate, launcher table, canonical object,
// URL rules or hash encoding) that changes one canonical form is a new algorithm version sl2,
// with its own prefix, vectors and migration; it is never a silent change of sl1. The same
// holds for ss1 and st1.
//
// Design notes (private): scan-engine §8.
package mcpid
