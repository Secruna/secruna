# test/integration/installmatrix

Rehearsal of `.github/workflows/install-matrix.yml` (NFR-0.4, NFR-0.3). The tests read the scripts out of the
workflow and run them with `bash`, so a change of the workflow is a change of what is tested.

| Test | Runs |
|---|---|
| `TestCellRehearsal` | The quick-start steps of a Linux cell in order, with the real installer template and doubles for `curl`, `sudo`, `npm`, `npx`, `uname` and `date` |
| `TestTable` | The script that writes the table of the release notes: complete, missing and surplus rows, failed cells |
| `TestReleaseFiles` | The comparison of the archives, the cask, the SBOMs and the installed binary with the checksum lists |
| `TestRegistryDocuments` | The Node.js program that writes the local npm registry (needs `node` on `PATH`) |

Each test holds broken inputs that must fail. Not covered: the macOS and Windows cells, the CI image step, the
signatures, npm and Homebrew themselves, and the network cut; only a run on hosted runners shows those.

Run: `tools/go test ./test/integration/installmatrix`. Allowed imports: standard library, `go-cmp`, `yaml`.
