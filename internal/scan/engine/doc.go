// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package engine is responsible for the following (tech-stack, repository
// layout).
//
// Orchestration, determinism, finding construction and fingerprints.
//
// Scan discovers, parses and models the repository and user units on disk,
// evaluates the rules and builds the findings; the caller renders the result
// and chooses the exit code. GitHubPipeline runs the stages after discovery
// over one repository that organisation mode holds in memory; no command
// starts it yet. SystemClock is the only access to the clock.
//
// Design notes (private): scan-engine §1, §2.10, §5.
package engine
