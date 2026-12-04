# Discovery fixtures: Codex

Fixtures of `internal/scan/discover/table_cursor_codex_test.go` (scan-engine §2.2.3).

| Directory | Content |
|---|---|
| `darwin/`, `linux/`, `windows/` | A file-system image per operating system: `$CODEX` of `bob` and the system files (`/etc/codex/`, `C:\ProgramData\OpenAI\Codex\`). `windows/C/` stands for the drive `C:\` |
| `repo/` | A repository unit with every project row and an `AGENTS.md` beyond the depth bound |

`$CODEX/auth.json` (a `{{secret:…}}` placeholder, no credential) and `$CODEX/packages/` are present on purpose: the
tests prove that neither is ever opened. Every `marker*` file and `history.jsonl` lie outside the table.
`$CODEX/managed_config.toml` exists only in the Windows image, where it is a row.

Stored names follow `../claude-code/README.md`: a leading `_` stands for `.`, and `AGENTS.fixture.md` stands for
`AGENTS.md`, using the same fixture naming convention.
