// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package introspect asks the MCP servers of the inventory what they say about themselves and
// their tools (scan-engine §8.6).
//
// Run contacts remote servers only, read-only and within limits. The only methods it sends
// are the handshake (server/discover, or initialize and notifications/initialized) and
// tools/list. Two other HTTP requests can go to the server's own host: the DELETE that ends a
// session the server opened, and, after a 401 without a Bearer challenge, up to two GETs of
// /.well-known/oauth-protected-resource without configured headers. It records hashes,
// lengths and names; description and instruction text stays in memory for the
// tool-description rules, and header values are never recorded.
//
// Design notes (private): scan-engine §8; mcp notes.
package introspect
