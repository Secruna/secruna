// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Command determinism is the driver of the CI job `determinism`: it scans
// every tree/ and home/ fixture input under testdata/fixtures/corpus/* and
// rules/*.tests/* with a built secruna and --deterministic, writes the
// JSON and SARIF results and their SHA-256 list, and compares the lists of
// two or more legs (two checkout directories, or Linux, macOS and Windows).
// Home inputs run in user scope; fixtures with both inputs also run in all
// scope. Their .user and .all outputs include user findings in SARIF.
// A difference, a missing file or a leg without results fails; the first
// differing fixture is printed with a unified diff of its JSON. With
// -across-os the legs come from different operating systems: --deterministic
// omits run.os, so repository-scope results must be identical, while user-
// and all-scope results, whose not_assessed rows follow the discovery table
// of the OS, must be present in every leg but are compared on one OS only
// (two runs in different work directories, limited with -scopes user,all).
// common reduces a list of passed tests ("<package> <Test>[/<subtest>]" per
// line, as the Scan steps of platforms.yml write it) to the tests whose
// function is declared in a _test.go file that go/build includes for every
// -goos, so that the Linux and Windows lists compare the tests built on both;
// the others are printed. An unreadable or empty list fails.
//
//	determinism scan -bin SECRUNA -work DIR -out DIR -min N [-root DIR] [-scopes repo,user,all]
//	                        (N: the least number of fixture scopes of the whole corpus, before
//	                        -scopes; optional only when -scopes leaves out a scope)
//	determinism pack DIR    (base64 of a gzip tar of DIR, SARIF by hash only, to stdout)
//	determinism compare [-across-os | -scopes repo,user,all] NAME=PATH...
//	                        (PATH: a scan output directory or a pack file)
//	determinism common [-root DIR] [-goos linux,windows] -out FILE LIST
//	                        (the lines of LIST built for every GOOS to FILE)
//	determinism eol         (git ls-files --eol on stdin: the worktree has the index line endings)
//
// Design: design notes, private: scan-engine §13.2 and §5.7; ADR 0026;
// requirements FR-1.21, NFR-0.10, NFR-0.3.
package main
