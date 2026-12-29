# `pkg/sign/keysets`

The key sets that a build embeds for the known-bad feed (ADR 0022).

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.1 (S1) |
| May import | the standard library only (`embed`, `io/fs`) |
| Imported by | `pkg/sign` |
| Design | Design notes (private): conventions §5.2, ADR 0022 |
| Status | **Prototype.** A build without tags embeds the release key sets; a build with the tag `testkeys` embeds the test key sets instead |

| File | Content | Embedded in |
|---|---|---|
| `feed-root.json` | The public `feed-root` key, a `secruna.keyset/v1` document | Builds without the tag `testkeys` (`release.go`) |
| `feed.dsse.json` | The `feed` key set as a DSSE envelope signed by the `feed-root` key | Builds without the tag `testkeys` (`release.go`) |
| `testkeys/feed-root.json` | The test `feed-root` key `secruna-feed-root-test` | Builds with the tag `testkeys` only |
| `testkeys/feed.dsse.json` | The documented test key `secruna-feed-test` of `docs/examples/scan`, signed by the test root | Builds with the tag `testkeys` only |

The test keys are derived from public seeds by the generator in `pkg/sign/keyset_test.go`
(`tools/go test ./pkg/sign -run TestTestKeyFiles -update` rewrites the two files). Anyone can sign with them: they
protect nothing. Every key id of a test key carries the marker `test`.

`tools/go run ./tools/repo-checks structure` (rule SEC-7) reads the files that a build without tags embeds under
`pkg/sign` and fails when one lists a key whose key id carries the marker; with `-tags testkeys` it names the two
test keys and fails. The same rule fails when non-test code under `pkg/sign`, or a package of this module that it
reaches, imports `os` or `syscall`, the packages that read the environment. The rule does not follow the standard
library or third-party modules, so it does not show that none of those reads the environment.
