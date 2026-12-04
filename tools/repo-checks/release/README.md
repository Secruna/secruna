# `tools/repo-checks/release`

Release gates over what a release build embeds.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| Design | ADR 0022 (design notes, private) decision 5, scan-engine.md §8.8 (design notes, private), SEC-18 |
| Governance | Part of `tools/repo-checks`, a governance path |
| Status | Prototype. Not yet called by `make snapshot` or the release workflow |

| Gate | Command | Fails when |
|---|---|---|
| Feed keys | `go run ./tools/repo-checks/release/cmd/feedkeys -date YYYY-MM-DD` | A key of purpose `feed` in the embedded feed key set expires more than 400 days after the release date. Exit 2 (cannot run, never a pass) without `-date`, when the build embeds no key set, or when it does not parse |

The owner procedure for the yearly key ceremony is `docs/dev/releasing.md` (design notes, private).
