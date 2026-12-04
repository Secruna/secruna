# Contributing

> **Status: pre-alpha, local-only.** The repository has no remote and is not public. Outside contributions cannot
> be accepted yet. This document states the rules that every change follows today and the terms that will apply
> to outside contributions from the first publication.

The binding document is the secure development lifecycle (design notes, private: SDL). Where this file and it
differ, it wins. Control and Evidence live in the private platform repository; this file covers this repository
only.

## Before you start

```sh
make setup   # once per clone or work tree
make check   # must pass before a change is handed over
```

`make check` needs the private names deny-list ([`tools/repo-checks`](tools/repo-checks/README.md)). A gate that
cannot run fails; do not work around it.

## Rules for every change

| # | Rule |
|---|---|
| 1 | **Tests first.** Write the test, run it, see it fail, then implement. A test that cannot fail proves nothing |
| 2 | **One purpose per change.** At most 600 changed lines and 40 files, outside `testdata/`, generated files and lock files |
| 3 | **Unit tests use no network and no real clock.** Output never depends on map order, locale or the current time |
| 4 | **Fail closed.** Unknown, absent or unparsable input never yields "clean", "pass", "evidenced" or "allowed". No evidence means "not assessed" |
| 5 | **No secrets, no personal data, no client or company names** in code, tests, fixtures, logs or documentation. Fixtures use the `{{secret:<pattern>:<n>}}` template, `acme` and `example.com` |
| 6 | **No claim the code cannot back.** A sentence a user may read as a promise needs an entry in `docs/claims.md` naming the test that backs it |
| 7 | **No weakened gate.** No `t.Skip`, `//nolint` without a rule name and a reason, `continue-on-error`, lowered threshold, deleted assertion or new ignore entry, unless the task says so |
| 8 | **No new dependency** without the owner's decision. Licences must be on the allow-list (`tools/repo-checks/licences/allowlist.txt`); a version younger than 7 days is not adopted unless it fixes a vulnerability; no install scripts |
| 9 | **Respect the repository boundary.** No Go file or `go.mod` references the platform repository (`github.com/secruna/platform`) or the former module `github.com/secruna/secruna/ee`. The dependency rules R1, R3, R4, R5 and R10 are listed in [dependency rules](docs/dependency-rules.md) |
| 10 | **Governance paths** (`.github/`, `tools/repo-checks/`, `Makefile`, lint and tool pins, dependency manifests, `SECURITY.md`, licence files, agent configuration) change only in a change of their own |
| 11 | **Generated files are never edited.** Change the source and run `make gen` |

Go conventions (ports and adapters, `context.Context` first, wrapped errors, no global state, injected time and
randomness, table-driven tests, a `doc.go` per package) are checked by `make lint`; the dependency rules are in
[docs/dependency-rules.md](docs/dependency-rules.md).

## Commits

- [Conventional Commits](https://www.conventionalcommits.org/) subject, at most 72 characters:
  `feat(scan): parse JSONC with positions`. Types: `feat`, `fix`, `test`, `build`, `ci`, `docs`, `refactor`,
  `chore`. Scopes: `scan`, `guard`, `pkg`, `rules`, `release`.
- A body of two to six lines: what changed and why.
- No tool or AI attribution lines, no generated-by footers, no emoji.
- The `commit-msg` hook checks the form and runs the names check on the message.

## Review

Every change is reviewed by someone who did not write it, and approved by the owner (SDL §3).

## Licence of contributions

Contributions are made under the Apache License 2.0 ([NOTICE](NOTICE)). From the first publication each commit of
an outside contributor must carry a `Signed-off-by:` line certifying the
[Developer Certificate of Origin](https://developercertificate.org/) (SDL §3.6). Control and Evidence are
proprietary and live in the private platform repository, which takes no outside contributions.

## Security reports

Do not open an issue for a vulnerability. See [SECURITY.md](SECURITY.md).
