// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Command prepublic is the audit of the whole git history that the owner runs
// before the repository becomes public (release checklist item 24). It writes
// a report with seven sections to a file outside the repository: secrets in
// the history (the pinned gitleaks); deny-listed names in every blob, path
// and commit; licence headers; deny-listed names under docs/; owner
// identifiers in every blob, path and commit; paths of the private and hold
// document classes (their names come from a list supplied at run time, as the
// deny-list does, and the section is not assessed without it); and a list of
// the files above 1 MiB and the binary files.
//
// The report holds no list term, no matched text, no secret and no path that
// itself matches a term. Exit codes: 0 clean, 1 a finding in sections 1 to 6
// or a failed check of the squashed tree, 2 a section could not run (it is
// then "NOT ASSESSED", never clean), 3 internal error. With --squash-tree DIR
// it also writes the tree of HEAD as a new repository with one commit and
// runs `make check` there. The owner procedure is part of the release notes
// of the owner (private).
//
// Design: release checklist item 24 and the document classes (design notes,
// private); requirements SEC-132, NFR-0.8, NFR-0.6, NFR-0.15.
package main
