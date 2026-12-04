# Discovery fixtures: MCP inventory records

Fixture of `internal/scan/report/inventory_mcp_test.go` (scan-engine §8.1). `dot-mcp.json` is read as the
project file `.mcp.json` of the unit `github.com/acme/app`, which the Copilot runtime also reads.

| Server | What it is for |
|---|---|
| `files` | `npx … --api-key <token>`: the record shows `command: npx`, the package coordinate and `pinned`, and no argument |
| `docs` | remote server with a token in the URL query and in a header: the record shows the host and the header names only |
| `local` | repository-local server (`repo_local: true`) with a password argument |
| `broken` | `args` is not a list: the entry has no launch identity and gets no record (it is returned as skipped) |

`{{secret:github_token:1}}` is expanded by the test. The values `acme-argument-value`, `acme-env-value`,
`acme-header-value`, `acme-password-value` and `acme-not-a-list` must never reach an inventory record.
