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
// RunStdio introspects stdio servers, each inside a container started by docker or podman
// without a host directory and without a variable of the configuration. The network is none,
// or bridge for a package launcher when --sandbox-network bridge is given. The command line
// sets only HOME; the image's variables and those the runtime sets in every container remain,
// and the proxy variables that docker and podman would copy from their own configuration are
// cleared, but other variables a runtime's configuration adds to every container are not.
// It returns ErrNoRuntime when neither runtime is found and ErrUntrustedRuntime when the one
// found is inside a scanned root, and records a server that would need the host as not
// introspected. The package starts no program by itself: the
// caller supplies the Host that does. The scan command does not call Run or RunStdio yet.
//
// Design notes (private): scan-engine §8; mcp notes.
package introspect
