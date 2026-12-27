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
// SECURITY DEFINER or sets or resets search_path (RESET ALL and a quoted
// name included, RESET of another plainly named setting not); a quoted body or literal
// (a DO block, dynamic SQL) that names DEFINER, SECURITY other than
// INVOKER or ROW LEVEL SECURITY, or search_path; and a stale allow-list
// entry or hash, so that the list and the migrations match one to one.
// The definition that the Up sections leave in force must also name every
// relation with its schema; an older definition need not, because an
// applied migration is not edited. An entry marked "unqualified: true"
// records that as an open finding and is stale once it is fixed. A gate that cannot run (bad allow-list,
// a note that names no test, no migration, oversized or unsplittable file)
// exits 2. Dynamic SQL that builds these words from smaller pieces than
// whole words, a relation after a comma in FROM and an unqualified
// function call are not detected. The lint does not judge what a function
// takes and returns either: SEC-52 bounds both to one credential, and the
// test that an entry's note names proves that by behaviour.
package definer
