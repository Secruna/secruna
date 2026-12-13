# Changelog — `secruna`

All notable changes to the `secruna` binary and the root Go module are recorded in this file.

The format follows [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) (design notes, private: tech-stack §9). Tags of this
module are `vX.Y.Z`. `secruna-control` has its own changelog in the private platform repository.

A user-visible change gets one line under "Unreleased"; a security-relevant change goes under "Security".

## [Unreleased]

The entries below are planned for v0.1.0 (Scan v0.1). The [v0.1.0 release notes](docs/release-notes/v0.1.0.md) hold
the precision table, the performance measurements and the known gaps.

### Added

- `secruna scan`: reads agent, MCP and workflow configuration and reports risky settings with the 46 rules of the
  Scan v0.1 catalogue, in table, Markdown, JSON and SARIF output.
- `secruna rules list` and `secruna rules show` print the rule catalogue offline.
- `secruna scan --deterministic` omits timestamps, host paths and `run.os`: a repository-scope JSON or SARIF result
  is byte-identical on Linux, macOS and Windows. User- and all-scope results are byte-identical only on the same
  operating system, because their not-assessed rows follow that system's discovery table. Without the flag the
  result names the operating system in `run.os`.
- `secruna scan --compare PREVIOUS.json` lists new, fixed, changed and unchanged findings against a previous
  result, in JSON, Markdown and the terminal table; `--fail-on-new` counts only new findings for `--fail-on`. A
  finding counts as fixed only if this run assessed it (complete run, its rule ran, its file parsed).
- `secruna report merge A.json B.json … -o merged.json` merges scan results, such as `--scope user` results of
  many devices, into one result with a per-unit table; `secruna report --format md SCAN.json` renders a saved result
  as Markdown.
- Prototype `secruna report --format pdf SCAN.json` prepares assessment data and invokes Typst 0.14 or 0.15 on
  `PATH`. Real-compiler integration tests exist but have not yet run; template compilation and PDF output remain
  unverified. Inventory data now includes recorded built-in bypass findings instead of a fixed cross-reference.
- `secruna scan --output html=FILE` and `secruna report --format html SCAN.json [-o FILE]` write the result as one
  self-contained HTML page (inline CSS and SVG, no script, nothing fetched from the network) with an A4 print view;
  `report --format html` exits with the scan's own exit code.
- `secruna scan` reads declarative custom rules from `<repo>/.secruna/rules/*.yaml` (or `rules.custom_dir`; at most 200
  files of 64 KiB, off with `rules.custom: false` or `--ignore-repo-config`); their findings carry `custom: true`.
  `secruna rules test [DIR]` runs their co-located test cases.
- Repository skeleton: the layout of tech-stack §3 (design notes, private), the pinned toolchain, the `make` gates,
  the repository checks under `tools/repo-checks`, and workflow definitions.
- `secruna guard status --limits` prints Guard's stated limits; `docs/public/guard-limits.md` carries the same text.
- `secruna mcp serve`: the read-only tools `list_findings` (filters by severity, rule and path; paging) and
  `explain_rule` (rule text from the embedded catalogue).
- `make reproduce`: rebuilds a given version in a clean container and compares the result with its checksums file.
- `secruna sync --dry-run --show` prints, as JSON, the requests the next sync would send, without sending them,
  assuming Control returns the membership and policy bundle already held; a sync that receives a new one can send
  more (a higher upload detail, or the records written on applying it).
- `secruna guard hook` sends an approver-routed Ask of an enrolled device to Control's approvers and holds the call
  for the rule's hold; before, every such Ask was answered as if the approvers were unreachable.
- `secruna scan` reads installed Claude Code plugins under `$CLAUDE/plugins/` (manifest, `hooks/hooks.json`,
  `.mcp.json`, plugin skills, agents and commands) and shell scripts bundled with skills; SCN-108 reports plugin
  command hooks and inline manifest definitions, and SCN-701 reads the bundled scripts.
- `secruna scan` inventories the MCP servers of Gemini CLI (`.gemini/settings.json` in the repository and the home
  directory), Windsurf (`~/.codeium/windsurf/mcp_config.json`) and Amazon Q Developer (`~/.aws/amazonq/mcp.json`,
  `.amazonq/mcp.json`, reported with client `generic`) and applies the MCP rules to them; OpenClaw configuration is
  reported as not assessed.

### Fixed

- `secruna sync` no longer fails with `sync.http_400` after enrolment. `guard apply`, `guard approve`,
  `guard pause`, `guard remove`, `guard doctor` and `sync` itself wrote the event log's `chain_id` as 32 hex digits,
  which the event schema and Control refuse (`400 events.invalid` for every event batch). Every writer now uses the
  UUIDv7 form the hook already used, the upload names a chain left by 0.1.0 to 0.1.2 by that form, and the one record
  whose hashed part still carries the old form (usually `guard.applied`) is withheld as a skipped entry.

### Security

- Release signing moves out of this repository's `release.yml` into a reusable workflow,
  `secruna/release-workflows/.github/workflows/build-sign.yml` (source: `tools/release-workflows`), which
  `release.yml` calls at a commit: the tag check, both builds, the signatures, a new build-provenance attestation
  step and the draft release run there. The identity in the verification commands of the README changes from
  `release.yml@refs/tags/<tag>` of this repository to `build-sign.yml@<commit>` of that repository, called by
  `secruna/secruna`; the generators, the install matrix and both workflows no longer accept the old identity. Not
  run yet: that repository does not exist and both new pins are placeholders, so no release can be made until the
  owner creates it.
- Device sync keeps the previous verified bundle. The device client can record evaluation failures: after three
  consecutive `evaluator_panic` or `deadline_exceeded` failures under a bundle received less than 24 hours ago it
  switches back to that bundle, reports `runtime_failure` and does not accept the failing version again. The Guard
  hook does not record failures yet.
- `pkg/policy` computes a weakening summary between two policies (rules or stages moving to observe, removed or
  loosened rules, new `skip_native_prompt`, loosened defaults and `mcp.unlisted`, settings and secret patterns).
- `secruna guard apply` refuses to write through a symbolic link that leads out of the client's configuration
  directory and, at system scope, into a directory that is not owned by root or that group or others may write.
- Guard refuses removal through symbolically linked configuration roots.
- `secruna guard apply` at system scope keeps emitted fragments inside the home directory of the invoking account.
- The GitLab Code Quality report neutralises display control characters taken from scanned files.
- `builtin/unguarded-agent` reads its flags from a versioned data file.
- Guard writes `cwd` and `repo.root` of each event record relative to the repository root, with `~` under the home
  directory, or absolute elsewhere; the absolute forms stay in the local-only member. `secruna sync` withholds a
  record that still contains the home directory, the user name as a path segment, or the user name as a whole word
  in `cwd`, `repo.root` or `paths`; the user name inside a longer word or in an encoded form is not detected.
