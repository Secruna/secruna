# Scan before a commit

Put the built `secruna` binary on `PATH`. Use this command from the repository:

```sh
secruna scan --staged --fail-on high --output table
```

Staged mode scans indexed candidates using their staged bytes. It scans
repository content only: `--staged` with `--scope user` or `--scope all` is a
usage error (exit 2), not a narrowed scan. A staged MCP token detected by
SCN-501 blocks the commit at this threshold; an unstaged token in an otherwise
clean staged file does not.

For a repository using the pre-commit framework, add this local hook to its
`.pre-commit-config.yaml`:

```yaml
repos:
  - repo: local
    hooks:
      - id: secruna-scan
        name: Scan staged agent configuration
        entry: secruna scan --staged
        language: system
        pass_filenames: false
        always_run: true
        args: [--fail-on, high, --output, table]
```

Run `pre-commit install` in that repository. Secruna also ships the same hook
entry in `.pre-commit-hooks.yaml` for consumers of a checkout. The binary is a
prerequisite: `language: system` does not build or install it.

The scan covers indexed candidates, including unchanged tracked files, rather
than just the paths changed by this commit. Discovery still starts with the
working tree: indexed paths absent from that walk are not candidates. If working
bytes differ, Scan reads a loose git object. Packed or unavailable objects yield
`staged_object_packed` and `not_assessed` with reason `input_unparsed`; pack files
are not read. That warning alone does not make the documented command exit
nonzero, even with `--strict`, so such a commit is not blocked. Objects become
packed after `git gc` or `git repack`. Inspect diagnostics and coverage before
treating a scan without findings as an assessment of every file.

For contributors, the optional root `.pre-commit-config.yaml` uses the existing
`bin/gofumpt`, `bin/golangci-lint`, `secruna` on `PATH`, and `bin/gitleaks` at
`pre-push`. The pinned linter uses `--fast-only` (the v2 spelling of `--fast`);
`make check` is still required. To try the configuration without installing
it as git hooks, use `pre-commit run --all-files`.
