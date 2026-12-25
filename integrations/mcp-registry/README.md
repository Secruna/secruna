# `integrations/mcp-registry` — MCP registry entry

`server.json` is the entry for the official MCP Registry.

| | |
|---|---|
| Licence | Apache-2.0 |
| First release | Scan v0.1 (S1) |
| Design | Design notes (private): mcp notes §5 |
| Status | Entry `io.github.Secruna/secruna`, pointing at the npm package `@secruna/cli` at the release version |

The entry starts the stdio server with `npx @secruna/cli mcp serve`, which scans the client's working directory by
default. The registry ties the npm package to the entry through the `mcpName` field of
`integrations/npm/cli/package.json`, so the entry is published only after a release that carries the field.
`TestRegistryEntry` (`internal/mcpserver`) validates the entry against the published registry schema and checks the
package version and `mcpName`. The version must be that of the newest release section of `CHANGELOG.md`, so the commit
that cuts a section also updates `server.json`.

The namespace is the GitHub organisation as GitHub spells it: the registry grants `io.github.Secruna/*` and
compares names case-sensitively, so a lowercase `io.github.secruna/...` entry is refused.

