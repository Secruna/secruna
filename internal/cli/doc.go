// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package cli is responsible for the following (tech-stack, repository
// layout).
//
// Cobra commands, flags, output formats (text, Markdown, JSON), exit codes; audit verify,
// evidence verify.
//
// Run builds the command tree for one command line and returns its exit code; README.md lists the commands.
//
// Design notes (private): scan-engine §5.8, §10; guard-runtime §13.
package cli
