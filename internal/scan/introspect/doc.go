// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package introspect asks the MCP servers of the inventory what they say about themselves and
// their tools (scan-engine §8.6).
//
// Run contacts remote servers only, read-only and within limits: the handshake
// (server/discover, or initialize and notifications/initialized) and tools/list, nothing
// else. It records hashes, lengths and names; description and instruction text stays in
// memory for the tool-description rules, and header values are never recorded.
//
// Design notes (private): scan-engine §8; mcp notes.
package introspect
