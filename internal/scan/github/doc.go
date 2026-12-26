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
// cache directory. On top of the client, Client.Scan scans the repositories
// of an organisation in memory through the Pipeline that the scan engine
// provides, and resumes from a state file. A symbolic link or a submodule at
// a configuration path is not assessed. No command starts it yet.
//
// Copilot cloud agent. The MCP configuration of the Copilot cloud (coding)
// agent is an mcpServers document with a tools list per server that a
// repository administrator enters on the repository settings page
// (https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/extend-coding-agent-with-mcp).
// That page describes the settings page only. The project's own references
// name no documented read-only endpoint that returns the document: that
// page as fetched on 2026-11-22 (Copilot integration notes §4.4, private)
// and the REST endpoints the GitHub Actions notes verified. This was not
// re-checked against the live vendor documentation: the REST reference
// (https://docs.github.com/en/rest/copilot) and the GraphQL Repository
// object are still to be read. So no endpoint, permission or response shape
// is recorded: the client requests nothing for it, and every scanned
// repository lists SCN-404 as not assessed with reason unsupported_in_mode
// (copilot.go). When the vendor documents such an endpoint, it is recorded
// here before the client calls it.
//
// The firewall settings of the same agent are not read either: the
// references name no read endpoint for them. No rule checks them, so no
// record of a result names them, and a result says nothing about that
// firewall.
//
// Design notes (private): scan-engine §2.10;
// github-actions notes §5, §6.
package github
