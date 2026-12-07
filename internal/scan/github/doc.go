// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package github is responsible for the following (tech-stack, repository
// layout).
//
// Organisation mode over the GitHub API. This package holds the read-only
// client: the token read from an environment variable and sent to the one
// configured API host only, the repository listing with its filters, trees
// with the fallback for truncated answers, blob batches over GraphQL with
// the raw refetch, the rate-limit rules and conditional requests with a
// cache directory. The scan of an organisation on top of the client is not
// implemented yet.
//
// Design notes (private): scan-engine §2.10;
// github-actions notes §5, §6.
package github
