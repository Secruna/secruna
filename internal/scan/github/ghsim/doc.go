// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package ghsim is a replay server that stands in for the GitHub API in
// tests: a seeded organisation, truncated trees, GraphQL blob batches, rate
// limits, ETags, a fake clock and a request log that never holds the token.
package ghsim
