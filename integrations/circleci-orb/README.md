# CircleCI orb source: `secruna/scan`

Apache-2.0 packaging; scan decisions belong in the binary. Design: ADR 0028 level 2
and scan-engine §10.6 (design notes, private).
The Orb Development Kit layout is `src/@orb.yml`, `commands/`, `executors/`,
`jobs/`, and `scripts/`. No external orbs or libraries are imported.

Prototype tooling (Python 3, POSIX shell and CircleCI CLI release `1.23.0`;
`tool.sh` refuses any `circleci version` output but `circleci 1.23.0 (<commit>)`):

```sh
# Supply verified release values via the environment before rendering.
python3 integrations/circleci-orb/render.py .cache/circleci-orb-src
sh integrations/circleci-orb/tool.sh pack .cache/circleci-orb-src > .cache/circleci-orb.yml
# Online validation; this command contacts CircleCI and needs an API token in CIRCLE_TOKEN.
sh integrations/circleci-orb/tool.sh validate .cache/circleci-orb.yml
```

`tool.sh` hands `CIRCLE_TOKEN` to `validate` only. It drops every other `CIRCLE*` variable and
points the CLI at empty configuration directories, so a developer's own CLI settings are not used.
`test/validate_test.sh` runs render, pack and validate in one step; without a token it exits 2.

Required render variables: `SECRUNA_CI_IMAGE` (the CI repository plus `@sha256:`
and 64 lowercase hex characters) and `SECRUNA_VERSION` (without a leading `v`).
Use a new render destination. The release process supplies verified matching release values;
syntactic pin validation and test fixture hashes are not release provenance.
The `version` input selects the expected installed version; it does not download binaries.
For a different version, render an orb with its corresponding image digest.

The `scan` command and job parameters are `path` (one path, default `.`), `fail-on`
(default `high`), `format` (comma/space-separated `md,json,sarif`, also `codequality`),
`baseline` (optional repository-relative path), `version` (rendered release version),
`args` (whitespace-separated extra switches), and `base-branch` (default empty).
Supported extra switches: `--strict`, `--deterministic`, `--no-color`, `--verbose`,
`--quiet`, `--experimental`. Do not use shell quoting or expansion in `args`.
JUnit goes to `secruna-reports/tests/scan.xml`; the report directory is replaced
on each invocation. The command includes test-result and artefact storage steps;
the job additionally selects the executor and checks out the repository.

On PR builds set `base-branch` to the target branch, and provide enough Git history
for a merge base. Empty input error: `CircleCI: base-branch is required for pull requests`.
Do not substitute `pipeline.git.base_revision`, which refers to the previous build.
Base protection applies only when CircleCI sets `CIRCLE_PULL_REQUEST`. CircleCI leaves it
unset, for example, on a push before its pull request is opened and in some pipelines triggered
through the GitHub App integration; such a run is a branch scan, and the head `.secruna/scan.yaml`
and baseline govern it. Treat only pull-request runs as the protected check.
With `path` set to a subdirectory, the watched configuration paths stay relative to the repository root.
Set job time/resource limits for Git operations in the consuming pipeline.

Offline checks (run from the repository root):

```sh
tools/go build -trimpath -o .cache/circleci-orb-secruna ./cmd/secruna
bash integrations/ci/test/circleci_orb_test.sh local .cache/circleci-orb-secruna
# With the verified image already loaded locally:
bash integrations/ci/test/circleci_orb_test.sh container "$SECRUNA_CI_IMAGE"
```

Container execution, live-platform verification and publication approval are still
outstanding, as is the registration of claims and requirements; this README records
prototype inputs and procedures only.
