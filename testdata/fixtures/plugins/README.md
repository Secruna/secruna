# `testdata/fixtures/plugins` — an installed Claude Code plugin and a skill with a bundled script

`home/` is a user home directory. As in the rule tests, a leading `dot-` of a path segment stands for a leading
dot (`dot-claude` is `.claude`), so that no client loads these files from this repository.

| File | What it holds |
|---|---|
| `dot-claude/plugins/cache/acme/lint/1.0.0/dot-claude-plugin/plugin.json` | Plugin manifest |
| `dot-claude/plugins/cache/acme/lint/1.0.0/hooks/hooks.json` | A `PreToolUse` command hook |
| `dot-claude/plugins/cache/acme/lint/1.0.0/dot-mcp.json` | A pinned stdio MCP server |
| `dot-claude/plugins/cache/acme/lint/1.0.0/skills/fmt/SKILL.md` | A plugin skill |
| `dot-claude/skills/acme/SKILL.md` | A user skill |
| `dot-claude/skills/acme/scripts/setup.sh` | Its bundled script, which downloads code and runs it (line 3) |

The plugin directory layout (`plugins/cache/<marketplace>/<plugin>/<version>/`) is the one the scan reads; see
`internal/scan/discover/doc.go`. Scan reads these files and never runs them.
