// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package definer is the migration lint for SECURITY DEFINER functions
// (SEC-52). It reads every *.sql file below -migrations and reports a
// symbolic link, an upper-case .SQL file or a Go migration it cannot check.
// It fails on a definer function missing from -allowlist, or whose
// definition hash (the statement without top-level comments) is not in the
// entry's sha256 list; one whose header does not have exactly one SET
// search_path clause listing unquoted schemas that end in pg_temp, matched
// outside string literals; a top-level ALTER that sets
// SECURITY DEFINER or sets or resets search_path; a quoted body or literal
// (a DO block, dynamic SQL) that names DEFINER, SECURITY other than
// INVOKER or ROW LEVEL SECURITY, or search_path; and a stale allow-list
// entry. A gate that cannot run (bad allow-list, no migration, oversized
// or unsplittable file) exits 2. Dynamic SQL that builds these words from
// smaller pieces than whole words is not detected.
package definer
