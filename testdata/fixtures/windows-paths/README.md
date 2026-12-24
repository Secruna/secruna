# Windows path fixtures

Fixture homes of `internal/cli/windows_paths_test.go`. A home is `common/`, the files that every operating system
keeps at the same place below the home directory, plus the directory of one operating system. The test copies both
into a temporary home and runs the built `secruna scan --scope all` natively: on Windows with `%USERPROFILE%` set to
that home and `%APPDATA%` to its `AppData/Roaming`, on macOS and Linux with `HOME` set to it.

`common/`:

| Client | Files |
|---|---|
| Claude Code | `.claude.json`; in `.claude/`: `settings.json`, `remote-settings.json`, `CLAUDE.md`, an agent, a command, a skill with two scripts, and a plugin with its manifest, hooks, MCP servers, agent, command and a skill with four scripts |
| Cursor | in `.cursor/`: `mcp.json`, `hooks.json`, `cli-config.json`, `permissions.json`, `sandbox.json`, `managed/team_1/hooks/check.json` |
| Codex | in `.codex/`: `config.toml`, `ci.config.toml`, `hooks.json`, `rules/default.rules` |
| Copilot | in `.copilot/`: `settings.json`, `mcp-config.json`, `permissions-config.json`, `hooks/check.json`, `copilot-instructions.md` |
| Gemini, Windsurf, Amazon Q | `.gemini/settings.json`, `.codeium/windsurf/mcp_config.json`, `.aws/amazonq/mcp.json` |
| Shell profiles | `.bashrc`, `.bash_profile`, `.profile`, `.zshrc`, `.zprofile`, `.config/fish/config.fish` |

One operating system:

| Client | `windows/` | `darwin/` | `linux/` |
|---|---|---|---|
| Claude Desktop | `AppData/Roaming/Claude/claude_desktop_config.json` | `Library/Application Support/Claude/claude_desktop_config.json` | none (no Linux location) |
| VS Code: `settings.json` and `mcp.json` of the user and of one profile, for `Code` and `Code - Insiders` | `AppData/Roaming/…/User/` | `Library/Application Support/…/User/` | `.config/…/User/` |
| Codex | `.codex/managed_config.toml` | none (Windows only) | none (Windows only) |

`expected-rule-ids.txt` lists the rule id of every expected finding; it is one list for Windows and macOS, so a
Windows run must report the same rules as the macOS fixture. `expected-rule-ids-linux.txt` is the same list without
the Claude Desktop finding. Every file must be the location of at least one finding, or be listed in the inventory
for the files that no rule reports (`inventoryOnly` in the test).

`TestWindowsPathsFixtureCoversTable` checks on every operating system, through a simulated Windows file system, that
each user-scope location Scan reads on Windows (the table of `internal/scan/discover`) has a file here.

A path segment that starts with `dot-` stands for one that starts with a dot, and `CLAUDE.fixture.md` for
`CLAUDE.md`. Synthetic names only.

Not covered here:

- The machine-wide Windows locations (`C:\Program Files\…`, `C:\ProgramData\…`) are fixed paths that a test cannot
  relocate without writing to the runner's system directories; they are covered by the in-process tests of
  `internal/scan/discover` and `testdata/fixtures/corpus/windows-paths/`.
- PowerShell profiles (`Documents\PowerShell\…`, `Documents\WindowsPowerShell\…`): discovery finds them, but Scan
  derives neither a finding nor an inventory entry from them, so a native run cannot show that they were read.
