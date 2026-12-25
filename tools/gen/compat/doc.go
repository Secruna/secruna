// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Command compat keeps the client-compatibility matrix of NFR-0.9 (gate G24). Its data is
// tools/gen/compat/matrix.json, one entry per run of the weekly job
// .github/workflows/client-compat.yml; from it the command generates docs/compatibility.md (tested
// version range per client, date of the last passing run, capability gaps per version from the
// B.8 table of internal/guard/compile) and internal/cli/compat.gen.go (the highest tested version
// per client that guard status compares with, guard-runtime §15 item 5). Run it from the
// repository root:
//
//	go run ./tools/gen/compat                  regenerate both files from matrix.json
//	go run ./tools/gen/compat record -date D -versions DIR -suites DIR [-summary F] [-title F]
//	                                           add the run of the job, then regenerate
//	go run ./tools/gen/compat check [-today D] [-max-age 14]
//	                                           the release check: fail when the last passing run
//	                                           in docs/compatibility.md is older than 14 days
//
// record reads one file per client in DIR of -versions (claude-code, cursor-cli, codex: the
// output of the client's --version) and one `go test -json` output per suite in DIR of -suites
// (clients, selfprotect, native, apply). A client passes a run only when its version is known and
// every client suite reports passing scenario evidence for it and no suite failed for it.
// The shared apply suite must report TestApplyRemoveByteIdentical passing. A suite that is
// absent, did not report a package result, or skipped or failed a test that names no client fails
// every client (fail closed); a skipped test that names a client fails that client. Codex remains
// failed because clients and selfprotect replay recorded payloads even in real mode; its installed
// version is not tested.
//
// Exit codes: 0 done (record: the run passed; check: fresh), 1 record: the run failed, check: the
// matrix is stale or unreadable, 2 refused or could not run.
//
// `make gen` does not run this generator (the Makefile is a governance path that this generator
// does not change); TestGeneratedUpToDate fails instead when a generated file is out of date.
//
// Design notes (private): guard-runtime §15 items 4 and 5; nfr NFR-0.9;
// SDL §2.1 G24 and §6 item 7.
package main
