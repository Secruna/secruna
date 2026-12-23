# Discovery fixtures: Claude Code

Fixtures of `internal/scan/discover/table_claude_test.go` (scan-engine §2.2.1).

| Directory | Content |
|---|---|
| `darwin/`, `linux/`, `windows/` | A file-system image per operating system: the home directory of `bob` and the managed locations. `windows/C/` stands for the drive `C:\` |
| `repo/` | A repository unit with every project and local row, plus files beyond the depth bounds |

Every `marker*` file lies outside the table; the tests prove that it is never opened. `too-deep.md` and
`a/b/c/d/CLAUDE.md` lie beyond the depth bounds and are not candidates. `C:\ProgramData\ClaudeCode\` is the legacy
path that is not read (difference D-5).

**Stored names.** Fixture files are stored under other names and the test file system maps them back: a leading `_` in a name stands for `.`
(`_claude/` is `.claude/`, `_mcp.json` is `.mcp.json`, `_claude.json` is `.claude.json`), and `CLAUDE.fixture.md`
stands for `CLAUDE.md`. Only the stand-in names listed in `dotName` of `table_claude_test.go` are mapped; any other
`_x` name keeps its name. As stored, the fixtures are not a real Claude Code layout: a test on a real file system
copies them into a temporary directory under the real names first (`realLayout` in `table_claude_test.go`).

`windows/C/Profiles/bob/relocated/` holds a `.claude.json` that is never read: on Windows the table reads
`%USERPROFILE%\.claude.json` even when `CLAUDE_CONFIG_DIR` is set.
