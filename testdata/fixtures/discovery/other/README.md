# Discovery fixtures: Copilot, VS Code, GitHub Actions and cross-tool files

Fixtures of `internal/scan/discover/table_other_test.go` (scan-engine §2.2.4 to §2.2.6).

| Directory | Content |
|---|---|
| `darwin/`, `linux/`, `windows/` | A file-system image per operating system: the home directory of `bob` (`$COPILOT`, the VS Code user directory and its `Code - Insiders` variant, shell and PowerShell profiles, Claude Desktop) and the managed locations (Copilot `managed-settings.json`, `policy.d`, `/etc/vscode/policy.json`). `windows/C/` stands for the drive `C:\` |
| `repo/` | A repository unit with every project row of §2.2.4 to §2.2.6, plus files that must not be candidates |

Files that must never be opened or are no candidate:

- `$COPILOT/config.json`, `mcp-oauth-config/`, `mcp-secrets/`, `logs/`, `session-state/`, `session-store.db`: the
  never-read rows of §2.2.4. Their content is a placeholder.
- `repo/.claude.json`, `repo/.claude/.credentials.json`, `repo/.codex/auth.json`, `repo/.cursor/cli-config.json`,
  `repo/claude_desktop_config.json`: name-only rows of §2.2.6 (the test marks them tracked); their content is a
  placeholder sentence and is never read. `repo/nested/.codex/auth.json` and `repo/.env.local` are untracked and are
  no candidates.
- `repo/CODEOWNERS`, `repo/docs/CODEOWNERS`: lose to `repo/.github/CODEOWNERS` (first found wins).
- Both composite suffixes are referenced: `ci.yml` uses `x/action.yml`; `release.yaml` uses `y/action.yaml`.
  The unit test also checks that unreferenced composites are absent.
- `repo/scripts/a/b/c/d/deep.sh`: beyond depth 4. `marker.sh`, `keybindings.json`, `hooks/notes.txt`: outside the table.

**Stored names.** As in `../claude-code/README.md`: a leading `_` in a name stands for `.` (`_github/` is `.github/`,
`_env` is `.env`, `_copilot/` is `.copilot/`), following the same fixture naming convention.

The shared repository image is walked with all three OS adapters. Both VS Code variants include settings, MCP
and profile files. Linux `home/bob/copilot/`, `home/bob/config/` and `home/bob/zsh/` exercise `COPILOT_HOME`,
`XDG_CONFIG_HOME` and `ZDOTDIR`; `copilot/` holds the never-read files too.
