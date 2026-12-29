// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package sarifupload compares the code-scanning alerts that GitHub created
// from an uploaded SARIF file with the findings the file was made from. The
// workflow sarif-upload.yml runs it nightly against a dedicated test
// repository, and over the recorded sessions in testdata (replay mode).
//
// Input: the expected.json of a corpus fixture (rule id, path and start
// line per finding) and a session: the open-alert lists of three steps,
// each in the format of GET /repos/{owner}/{repo}/code-scanning/alerts
// with its pages joined. "first" follows the first upload, "second" a
// second upload of the same SARIF file, "moved" the upload after a commit
// that inserted lines at the top of one file. The optional list "before"
// precedes the first upload and only tells whether an earlier run left
// alerts. Each expected finding must be exactly one open alert of the tool
// at its path and start line (shifted in "moved"), and the alert numbers
// of "second" and "moved" must equal those of "first": a re-upload creates
// no duplicate and a moved line keeps the alert identity (the
// primaryLocationLineHash assumption that scan-engine.md §6.1 marks
// UNVERIFIED). Absent or unparsable input fails closed (exit 2).
//
// The mode "fresh" (release.yml job sarif-fresh) asserts release checklist
// item 27 of sdl.md §6 over the sarif-upload.yml runs and their jobs: the job
// upload succeeded on main within the last 7 days in a scheduled or manual run
// of that workflow file; a skipped job does not count.
//
// The mode "actions-off" (live.sh, before every push) passes only when the
// test repository answers "enabled": false for GitHub Actions: the corpus
// fixture holds a deliberately vulnerable workflow that must never be live.
//
// Design: design notes, private: scan-engine §6.1 and §13.9 (row "SARIF schema
// validity and GitHub upload"); FR-1.9; PRD §9.3 criterion 5.
package sarifupload
