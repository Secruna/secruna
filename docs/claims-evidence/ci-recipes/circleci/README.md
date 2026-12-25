# CircleCI recipe on CircleCI cloud

Status: **run once, 2026-12-25**, against the published release 0.1.7 (CI image
`ghcr.io/secruna/secruna-ci@sha256:be96e12c88af10dd205bbd817ad81a16a8168afbc44eed24fd6a9efd6a3da8fb`, the
multi-architecture digest from the release's `image-digests.md`, signature verified with `cosign verify` before
the run).

The recipe was rendered from the `v0.1.7` tag with `python3 docs/ci/render.py circleci` and ran in a private
GitHub test repository connected through the CircleCI GitHub App, on the free plan, with the Docker executor.
`circleci config validate` accepted the rendered file. The default branch holds a harmless fixture; the pull
request adds a Claude Code hook that downloads and runs code, and a `.secruna/scan.yaml` that suppresses the hook's
findings, as in the Bitbucket trial.

| Job | Ref | Trigger | Scan exit | Result | Log |
|---|---|---|---|---|---|
| 1 | `main` | API, pipeline definition run | 0 | passed | `main.log` |
| 2 | `add-agent-hook`, pull request #1 into `main` | push | 1 | failed | `pull-request.log` |

The pull-request job had `CIRCLE_PULL_REQUEST` set, so the recipe fetched `main`, used the merge base as the PR base
and scanned with `--pr-base-dir`. Its report has four findings that the default branch does not: SCN-101 critical
(repository-committed hook), SCN-701 critical (hook downloads and runs code), SCN-710 high (scan configuration
changed in this pull request; the base commit's configuration was used) and SCN-705 low (hook fails open). Nothing
was suppressed. SCN-704 is not a finding: the report lists it as not assessed (`rule_skipped`). The default-branch
report has no findings. Both jobs uploaded `scan.md`, `scan.json` and `scan.sarif` as artifacts, the failed job
too, so `when: always` on `store_artifacts` works.

The logs come from a copy of the recipe with one extra step that prints the rule ids found in `scan.json`. That
JSON also lists the rule catalogue and the remediation texts, so the counts are catalogue entries plus findings;
compare the two logs to read the findings. The counts match the Bitbucket trial rule for rule.

## Differences between the harness and the platform

- No recipe change was needed. The `safe.directory` line added after the Bitbucket trial was in place; checkout
  and the merge-base fetch worked as the image's non-root user.
- With the GitHub App, the project's default trigger runs on pushes only. Opening the pull request did not start a
  pipeline. The pull-request build came from the next push to the branch, and `CIRCLE_PULL_REQUEST` was set for it.
- CircleCI puts `CIRCLE_OIDC_TOKEN`, `CIRCLE_OIDC_TOKEN_V2` and `CIRCLE_OIDC_TOKEN_V3` into every job, redacted in
  the log. The scan job is therefore not free of credentials, even when no context or project variable is set.
