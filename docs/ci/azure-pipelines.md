# Azure Pipelines

Prototype recipe; apply the [release parameters and trust requirements](README.md) before use.
Render with `python3 docs/ci/render.py azure-pipelines` and save the result as `azure-pipelines.yml`.
For a shell runner, render with `python3 docs/ci/render.py azure-pipelines --shell` and use the
checkout, platform environment and artefact settings below, omitting the container selection.

Use `BUILD_REASON=PullRequest` and the first parent of `BUILD_SOURCEVERSION`.
Configure the repository branch policy to require PR builds where YAML `pr` triggers are unavailable.
The PR checkout must be the platform merge commit, with its first parent available locally.
Do not check out the PR head instead: the first parent of an unmerged head commit is under the author's control.
For that reason the script stops with exit code 2 when HEAD differs from `BUILD_SOURCEVERSION` or that commit has
no second parent.
`vmImage` names the hosted agent that starts the job container; it cannot be pinned by digest, so the recipe names
a fixed version rather than `ubuntu-latest`. The scan runs in the container pinned by digest.

```yaml
trigger:
  - main
pr:
  - main
pool:
  vmImage: ubuntu-24.04
jobs:
  - job: secruna
    timeoutInMinutes: 10
    container: "@@CI_IMAGE@@"
    steps:
      - checkout: self
        fetchDepth: 0
        persistCredentials: false
      - script: |
          set -eu
          # The image runs as a non-root user and the agent may own the clone: trust the clone for git.
          export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0="${BUILD_SOURCESDIRECTORY:-$PWD}"
          mkdir -p secruna-reports
          work=$(mktemp -d "${TMPDIR:-/tmp}/secruna.XXXXXX")
          trap 'rm -rf "$work"' 0
          baseline=.secruna/baseline.json
          set --
          if [ "${BUILD_REASON:-}" = PullRequest ]; then
            source=${BUILD_SOURCEVERSION:-}
            case "$source" in *[!0-9a-fA-F]*|'') echo 'invalid PR merge commit' >&2; exit 2;; esac
            [ "${#source}" = 40 ] || [ "${#source}" = 64 ] || exit 2
            head=$(git rev-parse --verify HEAD) || exit 2
            [ "$head" = "$(git rev-parse --verify -q "$source^{commit}")" ] ||
              { echo 'checkout is not the PR merge commit' >&2; exit 2; }
            git rev-parse --verify -q "$source^2" >/dev/null ||
              { echo 'PR source version is not a merge commit' >&2; exit 2; }
            base=$(git rev-parse --verify "$source^1") || exit 2
            secruna-pr-base "$base" "$work/base" "$baseline" || exit 2
            set -- --pr-base-dir "$work/base"
          elif [ -e "$baseline" ]; then
            set -- --baseline "$baseline"
          fi
          secruna scan . --scope repo "$@" --output md=secruna-reports/scan.md \
            --output json=secruna-reports/scan.json --output sarif=secruna-reports/scan.sarif
        displayName: Scan
      - publish: secruna-reports/scan.md
        artifact: secruna-md
        condition: always()
      - publish: secruna-reports/scan.json
        artifact: secruna-json
        condition: always()
      - publish: secruna-reports/scan.sarif
        artifact: secruna-sarif
        condition: always()
```
