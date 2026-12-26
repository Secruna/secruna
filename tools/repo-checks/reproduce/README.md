# `tools/repo-checks/reproduce`

The reproducibility check of a release: `checksums-unsigned.txt`, the comparison of two builds, and the
rebuild gate of `release.yml`.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| Design | sdl.md §5.1, §5.3 (design notes, private), ADR 0015 (design notes, private), NFR-0.6, SEC-129 |
| Governance | Part of `tools/repo-checks`, a governance path |
| Status | Prototype. Nothing has run on a GitHub runner |

| Make target | Command | Fails when |
|---|---|---|
| `release-sums` | `reproduce sums -dist dist/release -out dist/release/checksums-unsigned.txt` | A target is missing, an unknown target or a second directory for one target exists (exit 2) |
| `rebuild-compare WANT=<file>` | `reproduce compare -want FILE -dist dist/release` | A binary differs or is absent on either side (exit 1, one `DIFFERENT <os>/<arch>` line each); the list does not parse (exit 2) |
| `rebuild-negctl WANT=<file>` | linux/amd64 relinked with the host name, then `compare` | The comparison does not fail with exit 1 naming linux/amd64 |
| `rebuild-local` | `snapshot SNAPSHOT_SKIP=docker`, `release-sums`, `reproduce` of that snapshot against its own list, `rebuild-negctl`: the rebuild job on one machine with the pinned GoReleaser and Docker | Any step fails, or `dist/release/metadata.json` has no version (exit 2) |
| `reproduce VERSION=… CHECKSUMS=<file>` | clean `golang` container running `container.sh`, then `compare` | As `rebuild-compare`; Docker or the list is missing (exit 2) |
| `workflows` | `reproduce workflow -file .github/workflows/release.yml` | rebuild does not run on `ubuntu-24.04-arm`, needs no build on `ubuntu-24.04`, runs no comparison or negative control; a job that signs or publishes does not need rebuild, runs on `always()`, or signs before `make rebuild-compare`; a comparison whose failure would not stop the job, or whose `WANT` file is not printed from the `make release-sums` output of the other build, counts as absent |

`checksums-unsigned.txt` has one line per target, sorted: `<sha256 in lower-case hex>  <os>/<arch>`.
