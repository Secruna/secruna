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
// Copilot cloud agent. The MCP configuration of the Copilot cloud (coding)
// agent is an mcpServers document with a tools list per server that a
// repository administrator enters on the repository settings page
// (https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/extend-coding-agent-with-mcp).
// That page describes the settings page only, and no documented read-only
// endpoint that returns the document was found, neither with Metadata and
// Contents read nor with Administration read. So there is no endpoint, no
// permission and no response shape to record: the client requests nothing
// for it, and every scanned repository lists SCN-404 as not assessed with
// reason unsupported_in_mode (copilot.go). When the vendor documents such an
// endpoint, it is recorded here before the client calls it.
//
// Design notes (private): scan-engine §2.10;
// github-actions notes §5, §6.
package github
