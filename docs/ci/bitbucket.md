# Bitbucket Pipelines

Prototype recipe; apply the [release parameters and trust requirements](README.md) before use.
Render with `python3 docs/ci/render.py bitbucket` and save the result as `bitbucket-pipelines.yml`.
For a shell runner, render with `python3 docs/ci/render.py bitbucket --shell` and use the
checkout, platform environment and artefact settings below, omitting the container selection.

Use the presence of `BITBUCKET_PR_ID`, with `BITBUCKET_PR_DESTINATION_COMMIT` and `BITBUCKET_PR_DESTINATION_BRANCH`.
The destination commit may be an abbreviated hash. The script fetches the destination branch, expands the hash and
stops with exit code 2 unless the commit is on that branch, so a pull request cannot name one of its own commits.
Whether the platform supplies the full or the abbreviated hash is unverified here.
Do not add a `default` pipeline with this step. A branch build scans with the head configuration, so on a
pull request's source branch it would give the head commit a passing build next to the failing pull-request build,
and a minimum-successful-builds merge check may count it. Branches other than `main` are scanned through their
pull requests. Whether the merge check counts only pull-request builds is unverified here.

```yaml
image: "@@CI_IMAGE@@"
clone:
  depth: full
definitions:
  steps:
    - step: &secruna
        name: Secruna
        max-time: 10
        script:
          - |
            set -eu
            # The image runs as a non-root user and the build agent owns the clone: trust the clone for git.
            export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0="${BITBUCKET_CLONE_DIR:-$PWD}"
            mkdir -p secruna-reports
            work=$(mktemp -d "${TMPDIR:-/tmp}/secruna.XXXXXX")
            trap 'rm -rf "$work"' 0
            baseline=.secruna/baseline.json
            set --
            if [ "${BITBUCKET_PR_ID+x}" = x ]; then
              base=${BITBUCKET_PR_DESTINATION_COMMIT:-}
              branch=${BITBUCKET_PR_DESTINATION_BRANCH:-}
              case "$base" in *[!0-9a-f]*|'') echo 'Bitbucket: invalid PR destination commit' >&2; exit 2;; esac
              case "$branch" in -*|'') echo 'Bitbucket: invalid PR destination branch' >&2; exit 2;; esac
              git check-ref-format "refs/heads/$branch" >/dev/null || exit 2
              git fetch --no-tags origin "+refs/heads/$branch:refs/remotes/origin/$branch" || exit 2
              base=$(git rev-parse --verify -q "$base^{commit}") ||
                { echo 'Bitbucket: PR destination commit not found' >&2; exit 2; }
              git merge-base --is-ancestor "$base" "refs/remotes/origin/$branch" ||
                { echo 'Bitbucket: PR destination commit is not on the destination branch' >&2; exit 2; }
              secruna-pr-base "$base" "$work/base" "$baseline" || exit 2
              set -- --pr-base-dir "$work/base"
            elif [ -e "$baseline" ]; then
              set -- --baseline "$baseline"
            fi
            secruna scan . --scope repo "$@" --output md=secruna-reports/scan.md \
              --output json=secruna-reports/scan.json --output sarif=secruna-reports/scan.sarif
        artifacts:
          upload:
            - name: secruna-reports
              type: shared
              capture-on: always
              paths:
                - secruna-reports/scan.md
                - secruna-reports/scan.json
                - secruna-reports/scan.sarif
pipelines:
  branches:
    main:
      - step: *secruna
  pull-requests:
    '**':
      - step: *secruna
```
