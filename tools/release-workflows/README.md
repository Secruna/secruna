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
| Status | Copied to `Secruna/release-workflows` and tagged `v1.0.0`, which `release.yml` pins by commit; v0.1.2 is the first release it signs. The release rehearsal runs it from this repository |

## Content

| File | Purpose |
|---|---|
| `.github/workflows/build-sign.yml` | The reusable workflow: tag signature, signer list and ancestry check; build and independent rebuild; signatures, SBOMs, build-provenance attestation; the draft release. Its header describes the jobs |
| `.github/workflow-policy.yaml` | The actions the workflow may use, read by the hardening check |
| `rehearsal-pin.sh` | Pins the release rehearsal to this tree (a commit of the branch `release-workflows`); not copied to the repository |

## Checks

From the root of the product repository:

```sh
tools/go run ./tools/repo-checks/workflows/cmd/reusable -root tools/release-workflows
tools/go run ./tools/repo-checks/reproduce/cmd/reproduce workflow -file tools/release-workflows/.github/workflows/build-sign.yml
```

`make workflows` runs both, and actionlint and zizmor on this tree. The first command refuses a tree in which a
workflow starts on anything other than `workflow_call`.

## Release rehearsal

`.github/workflows/release-rehearsal.yml` of the product repository runs this workflow with `dry-run: true` on a
branch, in about twenty minutes and without the platform test gates of `release.yml`: push a branch `rehearsal/<topic>`
(or, once the file is on the default branch, `gh workflow run release-rehearsal.yml --ref <branch>`) and approve the
environment `release` for the jobs `tag` and `release`. It runs the real build, rebuild and comparison, the Developer
ID signature and Apple notarisation, both images for both architectures, the keyless signature of `checksums.txt`
with its RFC 3161 timestamp and the verification of the signature, the checksums and the SBOMs, behind the egress
lists of a public release. It creates no tag, release or draft, pushes no image and stores no provenance attestation
(rule W16 of `tools/repo-checks workflows`); its one public trace is the transparency-log entry of the signature.
Its signer is this file at a commit of the branch `release-workflows` of `Secruna/secruna`, whose root is this tree:
after changing this tree, run `tools/release-workflows/rehearsal-pin.sh` and commit the new pin, or job `pin` of the
rehearsal fails.

## Limits

- The workflow fixes who signs and what is checked before signing. The build steps (`Makefile`,
  `.goreleaser.yaml`) still come from the tagged commit of the calling repository.
- The workflow reads the variables and the secrets of the environment `release` of the calling repository. A job
  that names the environment sees its secrets only under the names the caller passes (`secrets:` of the calling
  job, empty there): observed in the first rehearsal, which passed none and saw none.
- A change here reaches a release only after it is copied to `Secruna/release-workflows` and `release.yml` pins the
  new commit.
