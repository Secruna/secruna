# Discovery fixtures: Cursor

Fixtures of `internal/scan/discover/table_cursor_codex_test.go` (scan-engine §2.2.2).

| Directory | Content |
|---|---|
| `darwin/`, `linux/`, `windows/` | A file-system image per operating system: the home directory of `bob` and the system hooks file. `windows/C/` stands for the drive `C:\` |
| `linux/home/bob/cursor-relocated/` | The `CURSOR_CONFIG_DIR` target. Only its `cli-config.json` may be read; its `hooks.json` and `mcp.json` prove that nothing else relocates |
| `linux/home/bob/**/cli-config.json` | Both hold invented identity keys (`authInfo`, `model`) outside the row's allow-list; the model must not hold them |
| `repo/` | A repository unit with every project row, `.claude/settings*.json` (read once, `also_read_by: ["cursor"]`) and a rule beyond the depth bound |

Every `marker*` file lies outside the table and is never opened. `too-deep.mdc` lies beyond the depth bound of
`.cursor/rules/**/*.mdc`. Stored names follow `../claude-code/README.md`: a leading `_` stands for `.`.
