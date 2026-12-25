# GitLab CI

Prototype recipe; apply the [release parameters and trust requirements](README.md) before use.
Render with `python3 docs/ci/render.py gitlab` and save the result as `.gitlab-ci.yml`.
For a shell runner, render with `python3 docs/ci/render.py gitlab --shell` and use the
checkout, platform environment and artefact settings below, omitting the container selection.

Use `CI_PIPELINE_SOURCE=merge_request_event` and `CI_MERGE_REQUEST_DIFF_BASE_SHA` from the runner.
Enable merge-request pipelines for the project; review any existing workflow rules before combining jobs.
Keep the `CI_OPEN_MERGE_REQUESTS` rule before the branch rule: a branch pipeline scans with the head configuration,
so its result on a merge-request branch must not stand beside the merge-request result. The script stops with exit
code 2 if such a run starts. A branch pipeline that ran before the merge request was opened keeps its result on
that commit; require the merge-request pipeline to succeed before merging. That setting is unverified here.
A pipeline for an external pull request (a repository hosted elsewhere and connected to GitLab CI) supplies no
merge-request base. The script stops such a run with exit code 2; use the recipe of the hosting system instead.

```yaml
secruna:
  image: "@@CI_IMAGE@@"
  timeout: 10m
  variables:
    GIT_DEPTH: "0"
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
    - if: '$CI_COMMIT_BRANCH && $CI_OPEN_MERGE_REQUESTS'
      when: never
    - if: '$CI_COMMIT_BRANCH'
  script:
    - |
      set -eu
      # The image runs as a non-root user and the runner may own the clone: trust the clone for git.
      export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0="${CI_PROJECT_DIR:-$PWD}"
      mkdir -p secruna-reports
      work=$(mktemp -d "${TMPDIR:-/tmp}/secruna.XXXXXX")
      trap 'rm -rf "$work"' 0
      baseline=.secruna/baseline.json
      set --
      if [ "${CI_PIPELINE_SOURCE:-}" = external_pull_request_event ] || [ -n "${CI_EXTERNAL_PULL_REQUEST_IID:-}" ]; then
        echo 'external pull requests are not supported by this recipe' >&2; exit 2
      fi
      if [ "${CI_PIPELINE_SOURCE:-}" != merge_request_event ] && [ -n "${CI_OPEN_MERGE_REQUESTS:-}" ]; then
        echo 'branch has an open merge request; use the merge-request pipeline' >&2; exit 2
      fi
      if [ "${CI_PIPELINE_SOURCE:-}" = merge_request_event ]; then
        base=${CI_MERGE_REQUEST_DIFF_BASE_SHA:-}
        secruna-pr-base "$base" "$work/base" "$baseline" || exit 2
        set -- --pr-base-dir "$work/base"
      elif [ -e "$baseline" ]; then
        set -- --baseline "$baseline"
      fi
      secruna scan . --scope repo "$@" --output md=secruna-reports/scan.md \
        --output json=secruna-reports/scan.json --output sarif=secruna-reports/scan.sarif
  artifacts:
    when: always
    paths:
      - secruna-reports/scan.md
      - secruna-reports/scan.json
      - secruna-reports/scan.sarif
```
