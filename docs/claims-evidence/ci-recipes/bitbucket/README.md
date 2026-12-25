# Bitbucket Pipelines recipe on Bitbucket Cloud

Status: **run once, 2026-12-18**, against the published release 0.1.6 (CI image
`ghcr.io/secruna/secruna-ci@sha256:3fea27580bf1bb75523a944e6aa4a3924eeda14ec0a36bb54e96ac10d293663d`, signature
verified with `cosign verify` before the run).

The recipe of `docs/ci/bitbucket.md` ran in a private test repository on the free plan. The default branch holds a
harmless fixture; the pull request adds a Claude Code hook that downloads and runs code, and a `.secruna/scan.yaml`
that suppresses the hook's findings, as the local recipe harness does.

| Build | Ref | Scan exit | Result | Log |
|---|---|---|---|---|
| 6 | `main` | 0 | passed | `main.log` |
| 5 | pull request into `main` | 1 | failed | `pull-request.log` |

The pull-request report carries the findings the default branch does not: SCN-101 (repository-committed hook),
SCN-701 (hook downloads and runs code), SCN-705 and SCN-710 (scan configuration changed in this pull
request, from the base-commit rule). Nothing was suppressed. SCN-704 is not a finding: its count rises by one
because the SCN-101 remediation text names it, and the CircleCI trial's `scan.json`, with the same counts, lists
SCN-704 as not assessed. Both builds uploaded the three reports as the shared
artifact `secruna-reports`.

The logs come from a copy of the recipe with one diagnostic `after-script` that prints the exit code and the rule
ids found in `scan.json`. That JSON also lists the rule catalogue, so the counts in the log are catalogue entries
plus findings; compare the two logs to read the findings.

## Difference between the harness and the platform

The first pull-request build stopped before the scan with `fatal: detected dubious ownership in repository`: the
image runs as a non-root user and the build agent owns the clone. The recipe now trusts the clone directory for
git through `GIT_CONFIG_*` in its own script; `TestRecipes` checks that line. The builds above ran with it.
