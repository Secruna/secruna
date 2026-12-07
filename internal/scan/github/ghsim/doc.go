// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package ghsim is responsible for the following (tech-stack, repository
// layout).
//
// Replay server that stands in for the GitHub API in tests: a seeded
// organisation with paginated listing, truncated trees with subtree SHAs,
// GraphQL blob batches, contents, workflow permissions, rate limits, ETags,
// a fake clock and a request log that never holds the token.
//
// Design notes (private): scan-engine §2.10, §11.3 (bench-org-300), §13.
package ghsim
