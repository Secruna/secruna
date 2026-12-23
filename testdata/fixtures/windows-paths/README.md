# Windows path fixtures

Fixture homes of `internal/cli/windows_paths_test.go`, which builds `secruna` and runs `secruna scan --scope all`
natively: on Windows with `%USERPROFILE%` set to `windows/` and `%APPDATA%` to `windows/AppData/Roaming`, on macOS
with `HOME` set to `darwin/`, on Linux with `HOME` set to `linux/`. The homes hold the same files, each where its
operating system puts it:

| Client | `windows/` (below `%USERPROFILE%`) | `darwin/` (below `~`) | `linux/` (below `~`) |
|---|---|---|---|
| Claude Code | `.claude/settings.json`, `.claude.json` | same | same |
| Cursor | `.cursor/mcp.json`, `.cursor/hooks.json`, `.cursor/cli-config.json` | same | same |
| Codex | `.codex/config.toml`, `.codex/hooks.json` | same | same |
| Claude Desktop | `AppData/Roaming/Claude/claude_desktop_config.json` | `Library/Application Support/Claude/claude_desktop_config.json` | none (no Linux location) |
| VS Code | `AppData/Roaming/Code/User/settings.json`, `…/User/mcp.json` | `Library/Application Support/Code/User/settings.json`, `…/User/mcp.json` | `.config/Code/User/settings.json`, `…/User/mcp.json` |

`expected-rule-ids.txt` lists the rule id of every expected finding; it is one list for `windows/` and `darwin/`, so
a Windows run must report the same rules as the macOS fixture. `expected-rule-ids-linux.txt` is the same list
without the Claude Desktop finding. Every file must be the location of at least one finding.

A path segment that starts with `dot-` stands for one that starts with a dot. Synthetic names only.

Not covered here: the machine-wide Windows locations (`C:\Program Files\…`, `C:\ProgramData\…`) are fixed paths
that a test cannot relocate without writing to the runner's system directories; they are covered by the in-process
tests of `internal/scan/discover` and `testdata/fixtures/corpus/windows-paths/`. Also not covered natively yet: the
Windows-only `$CODEX/managed_config.toml`, Copilot (`%USERPROFILE%\.copilot\…`), `.cursor/permissions.json` and
`.cursor/sandbox.json`, `$CODEX/*.config.toml`, `$CLAUDE/agents|skills|commands` and `CLAUDE.md`, VS Code profiles,
and PowerShell profiles (not modelled by discovery).
