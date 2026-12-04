// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package discover is responsible for the following (tech-stack,
// repository layout).
//
// Which files to read per operating system, scope and repository.
//
// Resolve finds the unit of a PATH (the nearest ancestor holding .git, at
// most 32 levels up, never across a device) and its unit id from the origin
// remote in the git config; git is never executed. Patterns is the
// candidate-pattern table as data (one row so far, <repo>/.mcp.json), and
// ListCandidates reports the candidates of a unit with their size, mode and
// symbolic-link facts, without reading them.
//
// Design notes (private): scan-engine §2 (§2.1 units and scopes, §2.2.1, §2.5 step 9).
package discover
