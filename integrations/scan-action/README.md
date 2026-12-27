# `integrations/scan-action` — GitHub Action

Composite GitHub Action, published as `secruna/scan-action`. It installs the `secruna` release named by the
`version` input, after checking its SHA-256 against `checksums.txt` of the action tag, runs `secruna scan`, writes
the Markdown report to the job summary and, when asked, uploads the SARIF file to code scanning.

| | |
|---|---|
| Licence | Apache-2.0 |
| First release | Scan v0.1 (S1) |
| Design | Design notes (private): scan-engine §10, github-actions notes |
| Status | Released with `secruna` from v0.1.1 on. From 0.1.5 the action tag is the release version: secruna 0.X.Y is the action tag v0.X.Y, and `v0` follows the latest. Tags v1.1.1 to v1.1.5 of the earlier scheme stay and are not moved |

## Permissions

| Permission | When |
|---|---|
| `contents: read` | Always |
| `security-events: write` | Only with `upload-sarif: true` |
| `id-token: write` | Only with `upload: true` |

Run the action on `push` and `pull_request`. Do not run it on `pull_request_target` or `workflow_run`: those
events give the scanned code of a fork a token that can write. The action fails on them with exit code 2 unless
`allow-privileged-trigger` is `true`.

On a pull request the baseline and `.secruna/` are read from the base commit, not from the change under test. With
`fetch-depth: 2` that commit is in the checkout; otherwise the action fetches it, which fails for a private
repository checked out with `persist-credentials: false`.

## Example

```yaml
name: secruna
on: [push, pull_request]
permissions: {}
jobs:
  scan:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      security-events: write # only because upload-sarif is true
    steps:
      - uses: actions/checkout@<full commit SHA> # vX.Y.Z
        with:
          persist-credentials: false
          fetch-depth: 2 # the base commit of a pull request
      - uses: secruna/scan-action@<full commit SHA> # v0.1.8
        with:
          fail-on: high
          upload-sarif: true
```

Replace `<full commit SHA>` with the 40-character commit SHA of the action tag in the comment, not with the
`secruna` version: the action tag `v0.X.Y` installs `secruna` 0.X.Y.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Paths to scan, separated by blanks; each must be inside a git work tree |
| `fail-on` | `high` | `--fail-on`: the action fails when a finding is at or above this level |
| `format` | `sarif` | Extra outputs, comma-separated (blanks around a comma are allowed), among `sarif`, `json` and `md`, written to `${RUNNER_TEMP}/secruna/scan.<ext>`. The Markdown report is always written |
| `baseline` | empty | Path of a baseline file in the repository (`--baseline`); on a pull request its content comes from the base commit |
| `allow-privileged-trigger` | `false` | `true` lets the action run on `pull_request_target` and `workflow_run`. Set it only in a job without secrets and with a read-only token; the head commit of the pull request must then be checked out |
| `upload` | `false` | `true` uploads scan metadata to Control with the identity of the CI job; it is separate from `upload-sarif` |
| `upload-sarif` | `false` | `true` uploads the SARIF file with `github/codeql-action/upload-sarif`; without `sarif` in `format`, or with a value other than `true` or `false`, the action fails with exit code 2 before the scan |
| `sarif-category` | `secruna-scan` | Category of the upload and prefix of `automationDetails.id` |
| `version` | `0.1.8` | Secruna release; it must be listed in the action's `checksums.txt` |
| `args` | empty | Extra arguments for `secruna scan`, for example `--skip-rule SCN-704` |

Every input reaches the scripts as an environment variable. `path` and `args` are split into words at blanks,
tabs and newlines, without quote handling and without file-name expansion: neither a path nor an argument can contain a blank.
Text such as `$(…)` or a backquote is passed to `secruna` as it is.

## Outputs

| Output | Meaning |
|---|---|
| `exit-code` | Exit code of `secruna scan`: 0 nothing at or above `fail-on`, 1 at least one such finding, 2 usage or configuration error, 3 internal error or a JSON result whose counts cannot be read |
| `findings` | `summary.total` of the result |
| `fail-on-count` | `summary.fail_on_count` of the result |
| `sarif-file`, `json-file`, `markdown-file` | Paths of the files written; empty when not written |

The scan step does not fail on findings, so the summary and the upload still run; the last step exits with
`exit-code` (3 when there is none). The Markdown report goes to the job summary; above 1,000,000 bytes, with any
content already in the summary file, it is cut at a line boundary and ends with a line naming `markdown-file`,
which `actions/upload-artifact` can keep.
