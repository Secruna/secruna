// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package mcpserver is responsible for the following (tech-stack,
// repository layout).
//
// secruna mcp serve: stdio MCP server with the read-only tools scan_path,
// list_findings and explain_rule. Every string of a result that may come from
// a scanned file is neutralised and marked as untrusted data.
//
// Design notes (private): scan-engine §10; mcp notes.
package mcpserver
