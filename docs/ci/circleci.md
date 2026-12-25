# CircleCI

Prototype recipe; apply the [release parameters and trust requirements](README.md) before use.
Render with `python3 docs/ci/render.py circleci` and save the result as `.circleci/config.yml`.
For a shell runner, render with `python3 docs/ci/render.py circleci --shell` and use the
checkout, platform environment and artefact settings below, omitting the container selection.

Use the presence of `CIRCLE_PULL_REQUEST`. The target branch comes from the `base-branch` pipeline parameter.
Pipelines started by a push webhook cannot pass parameters, so those runs use its default: set the default to the
branch that pull requests target. For a pull request with another target, start the pipeline of its branch through
the CircleCI API and name the target in the request body, for example
`{"branch": "change", "parameters": {"base-branch": "release"}}`. Whether a pipeline started in this way carries
`CIRCLE_PULL_REQUEST` is unverified here; without it the run is a plain scan. An empty value
stops a pull-request run with exit code 2. Keep the parameter in the environment mapping, not in shell text.
Do not use `pipeline.git.base_revision` as a PR base; it identifies the previous build.
Use a checkout with sufficient history for the merge base; shallow history may require a fuller checkout.
The artefact steps carry `when: always` so that reports of a failed scan are kept; CircleCI accepted that key on
`store_artifacts` in the 0.1.7 trial (see `docs/claims-evidence/ci-recipes/circleci/`). Validate the rendered
configuration before use.
CircleCI adds OIDC tokens (`CIRCLE_OIDC_TOKEN*`) to every job; do not let a cloud role trust this project's OIDC
identity for pull-request builds.

A build of a branch before its pull request is opened has no `CIRCLE_PULL_REQUEST`. It runs the plain scan with the
head configuration, so a commit that suppresses its own finding can pass. With the CircleCI GitHub App, the default
trigger runs on pushes only: opening the pull request does not start a pipeline, and the earlier result stays on the
commit. Do not count that result for the pull request: push a further commit after opening it, or add a pull-request
trigger, and before merging check that the build of the head commit started after the pull request was opened. The
project setting that builds only branches with an open pull request avoids the earlier build; its effect on this
recipe is unverified here.

CircleCI configuration has no limit on a job's total run time; `no_output_timeout: 10m` stops the step only after
ten minutes without output. Use the plan's or the organisation's maximum job run time as the overall limit.

```yaml
version: 2.1
parameters:
  base-branch:
    type: string
    default: main
jobs:
  secruna:
    docker:
      - image: "@@CI_IMAGE@@"
    environment:
      SECRUNA_BASE_BRANCH: << pipeline.parameters.base-branch >>
    steps:
      - checkout
      - run:
          name: Scan
          no_output_timeout: 10m
          command: |
            set -eu
            # The image runs as a non-root user and the checkout may own the clone: trust the clone for git.
            export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0="$PWD"
            mkdir -p secruna-reports
            work=$(mktemp -d "${TMPDIR:-/tmp}/secruna.XXXXXX")
            trap 'rm -rf "$work"' 0
            baseline=.secruna/baseline.json
            set --
            if [ "${CIRCLE_PULL_REQUEST+x}" = x ]; then
              branch=${SECRUNA_BASE_BRANCH:-}
              [ -n "$branch" ] || { echo 'CircleCI: base-branch is required for pull requests' >&2; exit 2; }
              case "$branch" in -*) echo 'CircleCI: invalid base-branch' >&2; exit 2;; esac
              git check-ref-format "refs/heads/$branch" >/dev/null || exit 2
              git fetch --no-tags origin "+refs/heads/$branch:refs/remotes/origin/$branch" || exit 2
              base=$(git merge-base HEAD "refs/remotes/origin/$branch") || exit 2
              secruna-pr-base "$base" "$work/base" "$baseline" || exit 2
              set -- --pr-base-dir "$work/base"
            elif [ -e "$baseline" ]; then
              set -- --baseline "$baseline"
            fi
            secruna scan . --scope repo "$@" --output md=secruna-reports/scan.md \
              --output json=secruna-reports/scan.json --output sarif=secruna-reports/scan.sarif
      - store_artifacts:
          path: secruna-reports/scan.md
          when: always
      - store_artifacts:
          path: secruna-reports/scan.json
          when: always
      - store_artifacts:
          path: secruna-reports/scan.sarif
          when: always
workflows:
  scan:
    jobs:
      - secruna
```
