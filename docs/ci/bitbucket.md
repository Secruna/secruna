# Bitbucket Pipelines

Prototype recipe; apply the [release parameters and trust requirements](README.md) before use.
Render with `python3 docs/ci/render.py bitbucket` and save the result as `bitbucket-pipelines.yml`.
For a shell runner, render with `python3 docs/ci/render.py bitbucket --shell` and use the
checkout, platform environment and artefact settings below, omitting the container selection.

Use the presence of `BITBUCKET_PR_ID` and `BITBUCKET_PR_DESTINATION_COMMIT`.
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
            mkdir -p secruna-reports
            work=$(mktemp -d "${TMPDIR:-/tmp}/secruna.XXXXXX")
            trap 'rm -rf "$work"' 0
            set --
            if [ "${BITBUCKET_PR_ID+x}" = x ]; then
              base=${BITBUCKET_PR_DESTINATION_COMMIT:-}
              secruna-pr-base "$base" "$work/base" .secruna/baseline.json || exit 2
              set -- --pr-base-dir "$work/base"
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
