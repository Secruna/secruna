# Discovery fixtures: MCP entries of every client

Fixtures of `internal/scan/parse/model_mcp_clients_test.go` (scan-engine §8.1). One directory per client
row of the §8.1 mapping table, and one for the plugin file of the Claude Code row; each holds the client files with flat names and `expected-model.json`, the
`mcp_server` nodes of all files of the directory in the order of the test's case table.

| Directory | Files (logical path, scope) |
|---|---|
| `claude-code/` | `.mcp.json` (project), `~/.claude.json` (`mcpServers`: user; `projects.*.mcpServers`: local), `/etc/claude-code/managed-mcp.json` (managed), plugin `~/.claude/plugins/acme-tools/.mcp.json` (user) |
| `claude-code-plugin/` | `~/.claude/plugins/cache/acme/tools/1.0.0/.mcp.json` (user) |
| `cursor/` | `.cursor/mcp.json` (project), `~/.cursor/mcp.json` (user) |
| `codex/` | `~/.codex/config.toml` (user, with a plugin server), `.codex/config.toml` (project), `/etc/codex/config.toml` (managed) |
| `copilot/` | `~/.copilot/mcp-config.json` (user), `.github/mcp.json` (project), `.mcp.json` (project; same server as Claude Code's `files`, so one `launch_id`) |
| `vscode/` | `.vscode/mcp.json` (project), `~/.config/Code/User/mcp.json` (user) |
| `claude-desktop/` | `~/Library/Application Support/Claude/claude_desktop_config.json` (user) |

`{{secret:github_token:1}}` is expanded by the test. In `dot-claude.json` the keys other than `mcpServers` and
`projects` and the value `acme-plain-value` must never reach the model (privacy reader, §2.9).
