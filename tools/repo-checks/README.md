# `tools/repo-checks`

The repository's own gates: checks on the tree, the history and the configuration that no compiler or linter makes.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.1 (S1); the checks below exist from the repository bootstrap (R0) |
| Design | tech-stack.md §3.2, §3.3 (design notes, private), sdl.md §2 (design notes, private) |
| Governance | This directory is a governance path (sdl.md §3.3 (design notes, private)): a change here carries no other change |

Rule for every check: **a gate that cannot run fails.** Exit codes: `0` clean, `1` violation, `2` the check could
not run (missing list, missing input, unknown check name), `3` internal error.

Run a check with `GOWORK=off tools/go run ./tools/repo-checks <check>`; `make check` runs all of them.

| Check | What fails it | Gate | Package |
|---|---|---|---|
| `names` | A term of the private deny-list in a file, a file name or (with `-commits`) the commit history; **a missing, empty or too short list** | G12, SEC-131 | [`names`](names) |
| `negative-controls` | A test that still passes in a build with its sabotage tag | G16 | [`negctl`](negctl) |
| `npmscripts` | A `package.json` under `integrations/npm/` or `tools/gen/npm/` with install/prepare hooks (including pre/post), `gypfile: true` or a sibling `binding.gyp`; no such manifest, one over 1 MiB, or one that does not parse | NFR-0.6 | [`npmscripts`](npmscripts) |
| `workflows` | A workflow without top-level `permissions: {}`, an action that is not pinned by commit or not on the allow-list, a privileged trigger, untrusted input outside `env:`, a switched-off gate, a self-hosted runner | G13, SEC-127 | [`workflows`](workflows) |
| `headers` | A source file without the Apache-2.0 SPDX identifier | G11 | [`headers`](headers) |
| `vulns` | A critical or high advisory, or one of unknown severity, in an osv-scanner report over a lock file. Lower severities are printed on every run and do not fail the gate | G8 | [`vulns`](vulns) |
| `licences` | An integration dependency whose licence is not on the allow-list; an empty licence report | G11, SEC-128 | [`licences`](licences) |
| `boundary` | A source, module, build or workflow reference to the private repository or its paths | ADR 0030 | [`boundary`](boundary) |
| `layout` | A directory of the documented layout without a README; a Go package without `doc.go` or without a test | — (structure of the tree) | [`layout`](layout) |
| `commit-messages` | A subject that is not in Conventional Commits form or exceeds 72 characters; an attribution line; an emoji | project commit convention | [`commitmsg`](commitmsg) |

## The names deny-list

The list is private and never enters the repository, an issue, a pull request or a log.

| Where | Source |
|---|---|
| Developer machine | `~/.config/secruna-dev/denylist.txt`, mode `0600` |
| CI | The variable `SECRUNA_DENYLIST` (newline-separated), filled from the secret of the same name. When the variable is set, even to an empty value, the file is not read |
| Explicit | `-list FILE` |

Format: one term per line; `#` starts a comment line; the prefix `re:` marks an RE2 expression. Matching is
case-insensitive. A term of up to four characters matches only at word boundaries; a longer term also matches when
spaces, hyphens, underscores or dots split it. The list needs at least five entries.

On a match the check prints the file, the line and the **ordinal** of the term in the list, never the term, the
matched text or the line.

## Further checks

`structure` (import-graph rules R1 to R5 and R10), `claims`, the complete `workflows` rules, `required-tests` and
the other checks that `tools/repo-checks` dispatches are documented in their own packages. Asking for a check that
does not exist exits with code 2.
