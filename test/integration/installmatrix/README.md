# test/integration/installmatrix

Rehearsal of `.github/workflows/install-matrix.yml` (NFR-0.4, NFR-0.3). The tests read the scripts out of the
workflow and run them with `bash`, so a change of the workflow is a change of what is tested.

| Test | Runs |
|---|---|
| `TestCellRehearsal` | The quick-start steps of a Linux cell in order, with the real installer template and doubles for `curl`, `sudo`, `npm`, `npx`, `uname` and `date` |
| `TestTable` | The script that writes the table of the release notes: complete, missing and surplus rows, failed cells |
| `TestReleaseFiles` | The comparison of the archives, the cask, the SBOMs and the installed binary with the checksum lists |
| `TestRegistryDocuments` | The Node.js program that writes the local npm registry (needs `node` on `PATH`) |
| `TestMacOSFloor` | The check of the oldest macOS a binary declares, on the darwin binaries of this commit (cross-built) and on broken versions |
| `TestDraftDownload` | The release download with a token that sees the draft and with one that does not; the permissions of the cell |
| `TestWindowsNetworkCut` | The step that cuts the network of the installed programs on Windows, with doubles for the firewall and `curl.exe` |
| `TestUnprivilegedQuickStart` | The Linux step that repeats the archive and npm quick starts as a user without `sudo`, with doubles for `sudo` and the user |
| `TestSnapshotSignature` (tag `integration`) | The signing commands of a snapshot with the pinned `bin/cosign` (`make tools TOOLS=cosign`); no CI job runs it |
| `TestSampleRepoScan` | The real CLI on the sample repository, and the self-scan command of `release.yml` with the fixture below `testdata/` |

Each test holds broken inputs that must fail. Not covered: the macOS and Windows cells as a whole (macOS 13 has no
runner at all), the CI image step, the keyless signatures, npm and Homebrew themselves, and the real network cut and
firewall; only a run on hosted runners shows those.

Run: `tools/go test ./test/integration/installmatrix`. Allowed imports: standard library, `go-cmp`, `yaml`.
