# `tools/release-workflows` — Release workflow source

Responsibility (tech-stack §3.2): source of the reusable build, sign and attest workflow. This tree is copied to the
root of the separate repository `Secruna/release-workflows`; `release.yml` of the product repository calls
`.github/workflows/build-sign.yml` of that repository at a commit.

| | |
|---|---|
| Licence | Apache-2.0, as the root module and `tools/` (tech-stack §3, ADR 0010) |
| First release | Scan v0.1 (S1) |
| May import | — (tech-stack §3.2) |
| Design | Design notes (private): tech-stack §8 |
| Status | **Written, never run.** The repository `Secruna/release-workflows` does not exist yet, and the `actions/attest` step pins a placeholder commit |

## Content

| File | Purpose |
|---|---|
| `.github/workflows/build-sign.yml` | The reusable workflow: tag signature, signer list and ancestry check; build and independent rebuild; signatures, SBOMs, build-provenance attestation; the draft release. Its header describes the jobs |
| `.github/workflow-policy.yaml` | The actions the workflow may use, read by the hardening check |

## Checks

From the root of the product repository:

```sh
tools/go run ./tools/repo-checks/workflows/cmd/reusable -root tools/release-workflows
tools/go run ./tools/repo-checks/reproduce/cmd/reproduce workflow -file tools/release-workflows/.github/workflows/build-sign.yml
```

`make workflows` runs both, and actionlint and zizmor on this tree. The first command refuses a tree in which a
workflow starts on anything other than `workflow_call`.

## Limits

- The workflow fixes who signs and what is checked before signing. The build steps (`Makefile`,
  `.goreleaser.yaml`) still come from the tagged commit of the calling repository.
- The workflow reads the variables and the secrets of the environment `release` of the calling repository. How
  they reach a called workflow is taken from GitHub's documentation and has not been observed in a run.
- A change here reaches a release only after it is copied to `Secruna/release-workflows` and `release.yml` pins the
  new commit.
