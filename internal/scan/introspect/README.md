# `internal/scan/introspect`

MCP introspection: what a configured server says about itself and its tools.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.2 (S2) |
| May import (besides the standard library and approved libraries) | `pkg/mcpid`, `internal/scan/model` (the `mcp_tool` texts for the tool-description rules) |
| Imported by | `internal/scan/engine` |
| Design | Design notes (private): scan-engine §8, mcp notes |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | **Remote servers implemented; not yet called by the scan command.** `Run` introspects the `http` servers of the inventory when introspection is enabled: `server/discover`, or `initialize` and `notifications/initialized` when the server does not answer it, then `tools/list` page by page. It sends no other method; the only other HTTP requests are the `DELETE` that ends a session the server opened and, after a `401` without a Bearer challenge, up to two `GET`s of the same host's `/.well-known/oauth-protected-resource`, sent without configured headers. It records the protocol version, the server name and version, the length of the instructions, the authentication posture, per tool the name, `tool_hash`, description length, boolean annotation hints and classes of invisible characters, and the `surface_hash` of a complete listing. Description, title and instruction text is returned in memory only (`ServerRecord.Texts`) and is never part of the encoded record; header values are never recorded. Limits: connect 10 s (dial, proxy and TLS handshake together, for every request), 30 s per server, 50 pages, 1,000 tools, 8 MiB of response bodies. stdio servers are listed as not introspected; `sse` and `ws` servers are not supported yet |

## What a caller must know

- A record with status `introspected` is complete. `truncated` (a limit cut the listing) and `failed` carry no
  `surface_hash`; `not_introspected` carries the reason, for example `requires --allow-exec`.
- Requests go only to the host of the server's own `https` URL. A redirect to another host ends the introspection.
- Configured header values are sent only when the caller enables it. A value with a `${VAR}` reference is resolved
  and sent only for a server defined at user or managed scope, or for a host the caller allows; otherwise the header
  is not sent and a `header_withheld` diagnostic names it.
- Every diagnostic detail is one of the package's constants or `mcpid.DuplicateToolName`. No detail carries text
  from a server, a URL, a header value or an error message. Server names from the configuration are recorded with
  invisible characters escaped and cut to 128 bytes.
- Credentials in a server URL (`https://user:password@host/…`) are never sent.
