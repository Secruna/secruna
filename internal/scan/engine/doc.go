// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package engine is responsible for the following (tech-stack, repository
// layout).
//
// Orchestration, determinism, finding construction and fingerprints.
//
// Scan discovers, parses and models the repository and user units, evaluates
// the rules and builds the findings; the caller renders the result and chooses
// the exit code. GitHubPipeline gives the same stages for a repository of
// organisation mode, which is read from memory.
//
// Design notes (private): scan-engine §1, §5.
package engine
