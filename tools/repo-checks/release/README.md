# `tools/repo-checks/release`

Release gates over what a release build embeds.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| Design | ADR 0022 (design notes, private) decision 5, scan-engine.md §8.8 (design notes, private), SEC-18 |
| Governance | Part of `tools/repo-checks`, a governance path |
| Status | Prototype. `TestFeedKeysOutlive400Days` runs the gate over the release key set at the date of the newest section of `CHANGELOG.md`, in `make test` and, as a required test, in the job `required-tests` of the release workflow, which the signing build needs. `make snapshot` does not run this gate; its structure check limits a feed key to 400 days from `not_before` |

| Gate | Command | Fails when |
|---|---|---|
| Feed keys | `go run ./tools/repo-checks/release/cmd/feedkeys -date YYYY-MM-DD` | A key of purpose `feed` in the embedded feed key set expires more than 400 days after the release date. Exit 2 (cannot run, never a pass) without `-date`, when the build embeds no key set, or when it does not parse or is not signed by the embedded `feed-root` key |

A new key set is therefore embedded in the same change as the changelog cut of its release: before the cut, the
newest section is the previous release, and a key made after that release may expire more than 400 days after it.

The owner procedure for the yearly key ceremony is `docs/dev/releasing.md` (design notes, private).
