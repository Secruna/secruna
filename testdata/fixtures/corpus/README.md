# End-to-end corpus

Fixtures of `internal/cli/scan_e2e_test.go`: each directory is one fixture with

| Path | Content |
|---|---|
| `tree/` | the repository; the test adds `.git/config` and the index of `tree.git-index.yaml` |
| `tree.git-index.yaml` | the tracked files (`internal/scan/discover/gitindex` spec) |
| `home/` | the home directory the user scope reads (`HOME` of the scan) |
| `links.txt` | optional: `LINK -> TARGET` lines, both relative to `home/`; the test creates the links |

A path segment that starts with `dot-` stands for one that starts with a dot. Synthetic names only.

- `clean/`: agent configuration with no risky setting; no scope may report a finding above `low`.
- `multi-client/`: Claude Code, Cursor, Codex, Copilot, VS Code and GitHub Actions in one repository and one home,
  so that the corpus populates every model kind. Scripts in it would leave a sentinel file if anything ran them.
- `redaction/`: the redaction corpus of `internal/cli/redaction_corpus_test.go` (scan-engine §13.5).
  Every secret template in JSON, JSONC, TOML, YAML, front matter, `.env`, shell lines, URL userinfo and
  query, arguments and headers; the template number `n` tells the positions of one file apart (`.mcp.json`: 1 env,
  2 arguments, 3 headers; `.cursor/mcp.json`: 1 userinfo, 2 query). `{{secret:high_entropy:11}}` and higher numbers
  stand where no key name marks them, so only the redaction-only pattern `high_entropy_unkeyed` finds them; the hook
  command of `.cursor/hooks.json` is the one whose text every output shows. Its rules report `input_unparsed` by
  design, so `scan_e2e_test.go` leaves it out. `redaction/negative/` is the negative control: a secret as an MCP
  server name; the test adds a workflow file whose name is a secret.

Incident fixtures (`internal/cli/corpus_test.go`), each with an `expected.json` holding every finding
of `secruna scan --scope all`, keyed by rule and location, with its whole evidence, and any not_assessed record an
incident rule must keep. The same file is the expectation of `--scope repo` and `--scope user` (the findings of
their units) and of the SARIF and markdown reports (rule, severity, unit, path and line):

- `cve-2025-59536/`: committed hook running a tracked script with a download-and-execute line (after an `exit`, so
  running it leaves only a sentinel), a redirected API base URL and an `.mcp.json` server approved from the
  repository (SCN-101, 102, 103, 701).
- `ms-actions-writeup/`: `pull_request_target`, checkout of the pull-request head, the agent action with a
  personal-access-token-like secret and a job-level secret (SCN-601, 602, 604, 608).
  `TestCorpusInterpolationViaEnv` appends a step that reads event text through `env` (SCN-604 at medium).
  `TestCorpusCommentTrigger` runs the same workflow on `issue_comment` (SCN-601 at high, no SCN-602).

`windows-paths/` has no `tree/` or `home/`: `drive/C/` is a Windows drive (home `C:\Profiles\alice`, with Claude
Code in `.claude.json` and `.claude\`, Claude Desktop and VS Code under `AppData\Roaming`, managed settings of Claude
Code and Copilot under `Program Files`, and system files of Copilot, Cursor, Codex and Gemini CLI under `ProgramData`).
`ProgramData\ClaudeCode` is a place Claude Code no longer reads; nothing in it may be reported.
`TestCorpusWindows` scans its user unit in-process through `engine.Options.User` (an injected operating system,
environment and read-only file system), so it runs on any runner; `expected.json` holds every user-scope finding.
`TestCorpusWindowsAppData` scans the same files with `APPDATA` set to another drive, to an empty directory and to a
missing one.
The built-binary corpus tests leave it out.
