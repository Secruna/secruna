# `testdata/fixtures/clients-extra`

MCP configuration of the additional clients: Gemini CLI (project and user `settings.json`), Claude Desktop,
Windsurf and Amazon Q Developer, one server each. The project Gemini CLI file holds a literal token, written as the
template `{{secret:github_token:1}}` that the test expands; the other files hold references only.

`expected.json` is the inventory (one record per MCP server: unit, client, scope, path, name, transport, URL) and
the findings of the shared SCN-5xx rules after a scan of scope `all`. The Gemini CLI project file and the Amazon Q
file are placed in a repository; the others under a macOS home, through an injected file system. The test is
`internal/scan/engine/clients_extra_test.go`.

| File | Placed at |
|---|---|
| `gemini-project-settings.json` | `<repo>/.gemini/settings.json` |
| `amazonq-mcp.json` | `<repo>/.amazonq/mcp.json` |
| `gemini-user-settings.json` | `~/.gemini/settings.json` |
| `windsurf-mcp-config.json` | `~/.codeium/windsurf/mcp_config.json` |
| `claude-desktop-config.json` | `~/Library/Application Support/Claude/claude_desktop_config.json` |
