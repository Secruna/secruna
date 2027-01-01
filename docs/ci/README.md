# CI recipes (prototype)

These recipes implement the level 1 interface in scan-engine §10.6 and ADR 0028.
Release pins and hosted-platform behaviour remain unverified; do not treat these templates as release artefacts.
No verified release image digest or rendered release installer is supplied in this repository yet.
Before release, verified pins must be substituted, the container harness executed and all four platforms trialled.

Set `SECRUNA_CI_IMAGE` to the verified release reference in the form
`ghcr.io/secruna/secruna-ci@sha256:<64 lowercase hexadecimal characters>`.
Obtain the digest from the verified release, not from an untrusted pull request.
Run the renderer named on the platform page and install its output as the pipeline file.
Never paste the unrendered `@@CI_IMAGE@@` template into an active pipeline.
Refer to every image by digest, never by tag.
Python 3 is required for rendering only; the rendered scan scripts use POSIX shell and Git.

The renderer rejects missing or malformed release pins before emitting a recipe. <!-- claim: CLM-ci-recipe-pins -->
Syntax validation is not verification of provenance. Before rendering, verify the release signature and checksums
using the release procedure; keep the chosen pins under maintainer control.

In the offline recipe fixtures, all four PR scripts exit 1 with SCN-701 and SCN-710 despite head suppressions, branch scripts exit 0, and both runs write Markdown, JSON and SARIF reports. <!-- claim: CLM-ci-recipe-fixtures -->
In the offline recipe fixtures, every recipe exits 2 without a scan report when the PR base is empty, malformed or unknown, including CircleCI's missing `base-branch` parameter, and the GitLab recipe does the same for an external pull-request pipeline. <!-- claim: CLM-ci-recipe-bases -->
Reports belong under `secruna-reports/`; retain them even after a failed scan and restrict artefact access.
Use a fresh checkout for each job, sufficient Git history, and a writable checkout for the image's non-root user.
In the offline recipe fixtures, a branch run applies `.secruna/baseline.json` from the checkout, and a PR run applies the copy at the base commit and reports an edit of the file as SCN-710. <!-- claim: CLM-ci-recipe-baseline -->
The path is set once, in the `baseline` variable of each script; change it there to use another file.
Do not rely on the `baseline` key of `.secruna/scan.yaml`: the scanner of this version does not apply it, and a PR
that changes a file named only there gets no SCN-710 for that file.

## Shell runners

Set `SECRUNA_INSTALL_VERSION` to the release version without `v` and `SECRUNA_INSTALL_SHA256` to the verified
SHA-256 of that release's `install-ci.sh`. Render the platform page with `--shell`.
The output combines this bootstrap with the same scan script extracted from the YAML recipe. <!-- claim: CLM-ci-recipe-shell -->
Provide POSIX shell, Git, curl, a SHA-256 utility and the archive utilities required by the release installer.
Run it after checkout, with the platform variables present, inside a secret-free job with a ten-minute time limit
where the platform offers one (CircleCI bounds only a step's time without output; see its page).
Retain the platform's artefact steps and propagate the script's exit status. Remove the container selection.
Use a temporary installation directory and remove it at shell exit, as in this bootstrap.

The shell bootstrap verifies the downloaded installer's SHA-256 before executing it. <!-- claim: CLM-ci-recipe-installer -->

```sh
set -eu
install_work=$(mktemp -d "${TMPDIR:-/tmp}/secruna.XXXXXX")
trap 'rm -rf "$install_work"' 0
curl --proto =https --proto-redir =https --tlsv1.2 -fsSL --max-time 120 --max-filesize 1048576 \
  -o "$install_work/install-ci.sh" "https://github.com/secruna/secruna/releases/download/v@@INSTALL_VERSION@@/install-ci.sh"
if command -v sha256sum >/dev/null 2>&1; then
  got=$(sha256sum "$install_work/install-ci.sh")
else
  got=$(shasum -a 256 "$install_work/install-ci.sh")
fi
got=${got%% *}
[ "$got" = '@@INSTALL_SHA256@@' ] || { echo 'installer SHA-256 mismatch' >&2; exit 2; }
SECRUNA_INSTALL_DIR="$install_work/bin" sh "$install_work/install-ci.sh"
PATH="$install_work/bin:$PATH"
export PATH
# The scan script adds its own temporary directory; keep both cleanups.
```

## Trust requirements

Apply ADR 0028's base-selection rules and SDL §2.3's secret-free untrusted pipeline and least-privilege principles.
Use read-only checkout access, no deployment credentials, no privileged runner or host socket, and no secret-bearing
context for untrusted PRs. Review checkout credentials and fetch access separately from artefact permissions.
Base-configuration protection does not protect a pipeline whose definition an attacker can change.
Require a separately maintained check or a trusted pipeline definition before relying on its result for a merge.
Base-configuration protection applies only to pull-request runs. A branch run scans with the head configuration, so
its result on a pull request's head commit must not count for the merge; each page limits such runs.

- **GitLab:** review fork merge-request pipelines and any option to run them in the parent project; withhold parent
  secrets and protected variables from untrusted jobs. Project settings and fork behaviour are **unverified** here.
- **Azure Pipelines:** ADR 0028 explicitly leaves the fork secret setting's default and wording to reference work.
  Disable secrets for fork builds, restrict checkout permissions, and verify branch-policy triggers and merge checkout.
  Those settings and the CI image's container-job prerequisites are **unverified** here.
- **Bitbucket:** keep repository, workspace and deployment secrets out of untrusted PR jobs. Use only the checkout
  access needed for the destination commit. Fork triggering and artefact retention after failure are **unverified** here;
  the Code Insights authentication question in ADR 0028 concerns the later native wrapper.
- **CircleCI:** withhold restricted contexts and project secrets from fork PRs. Review checkout-key privileges and
  base-branch parameter provenance. Fork triggering, checkout credentials and image compatibility are **unverified** here.

## Local evidence

Build a local binary with `tools/go build -trimpath -o .cache/recipes/secruna ./cmd/secruna`, then run
`bash integrations/ci/test/recipes_test.sh local .cache/recipes/secruna`.
For a locally built release CI image, use `bash integrations/ci/test/recipes_test.sh container "$LOCAL_CI_IMAGE"`.
Use an already built local image for container mode, with image pulls and network access disabled.
The container command has not yet been executed for this prototype. The local mode is the CI check.
The `secruna` binary of this version does not read GitLab CI, Azure Pipelines, Bitbucket Pipelines or CircleCI
configuration files, so its scan of the rendered recipes does not assess them: its empty result is not evidence about
the recipes. The rule families below are run over them in the self-scan instead.

## Rule families per system

Scan v0.2 defines one rule family per CI system, each mirroring the GitHub Actions rules SCN-601 to SCN-609 for that
system's pipeline file (ADR 0028). The generated page of each rule under [rules](../scan/rules/README.md) states what
it checks. The `secruna` binary of this version runs none of them, with or without `--experimental`: the scan engine
does not read these pipeline files yet, and the rules run only in the rule-test harness.

Every rule of the four families has status `experimental`, confidence `low` and release `scan-0.2`.
Every rule of the four families has at least three true-positive and three true-negative fixture cases, and each case yields exactly its expected findings in the rule-test harness. <!-- claim: CLM-ci-rule-fixtures -->

The table names every rule of the four families beside the GitHub Actions rule it mirrors, and the pipeline files the
rule-test harness reads for each system.

| Concern (GitHub Actions rule) | GitLab CI | Azure Pipelines | Bitbucket Pipelines | CircleCI |
|---|---|---|---|---|
| Files read | `.gitlab-ci.yml` and the files it names in `include:` `local:` | `azure-pipelines.yml`, `azure-pipelines.yaml` and YAML files under `.azure-pipelines/` | `bitbucket-pipelines.yml` | `.circleci/config.yml` and YAML files under `.circleci/` |
| Agent reachable from an untrusted trigger (SCN-601) | SCN-621 | SCN-631 | none: SCN-641 is unused | none: SCN-651 is unused |
| Untrusted change fetched before the agent runs (SCN-602) | SCN-622 | SCN-632 | SCN-642 | SCN-652 |
| Access checks of the agent widened (SCN-603) | none: SCN-623 is unused | none: SCN-633 is unused | none: SCN-643 is unused | none: SCN-653 is unused |
| Untrusted text in the agent prompt or a shell command (SCN-604) | SCN-624 | SCN-634 | SCN-644 | SCN-654 |
| Permission checks of the agent disabled (SCN-605) | SCN-625 | SCN-635 | SCN-645 | SCN-655 |
| Agent image, include, template, orb, pipe or install not pinned (SCN-606) | SCN-626 | SCN-636 | SCN-646 | SCN-656 |
| Token for the agent job (SCN-607) | SCN-627, ID token | SCN-637, job access token | SCN-647, OIDC token | SCN-657, OIDC token through a context |
| Additional secrets exposed to the agent (SCN-608) | SCN-628 | SCN-638 | SCN-648 | SCN-658 |
| Agent output (SCN-609) | none: SCN-629 is reserved | SCN-639, logging commands | none: SCN-649 is reserved | none: SCN-659 is unused |

An unused id has no counterpart on that system, as the rule catalogue explains; a reserved id has no rule defined yet.

## Self-scan of the wrappers

The test `TestWrapperSelfScan` in `integrations/ci/test` runs each rule family through the rule-test harness over
the recipe of its system's page, the GitLab CI/CD component template (`integrations/gitlab-component`) and the CircleCI
orb sources (`integrations/circleci-orb`) packed into one configuration, with the scripts included and every parameter
at its default value. The test packs the orb itself; it does not run `orb pack` of the CircleCI CLI. An orb used with
other parameter values is not covered.

The Azure DevOps task (`integrations/azure-devops`) and the Bitbucket pipe (`integrations/bitbucket-pipe`) have no
pipeline file of their own. For each, the test builds a pipeline that contains the wrapper's shell script (`scan.sh`,
`pipe.sh`) as an inline step, and runs the family of that system over it. This covers the script text only: the task's
`index.js`, the installer, the pipe's Code Insights reporter and a pipeline that refers to the task or the pipe are not
judged.

The test reports SCN-635 and SCN-636 as not assessed for the Azure Pipelines recipe and for the script of the
Azure DevOps task: these rules do not distinguish the shell's command substitution `$(…)` from an Azure macro, and do not
judge a script that contains either. The test therefore also runs the family over a copy of each in which backquotes
replace each `$(…)`. The copy of the task's script is still not assessed by the two rules, because it runs the installer
`install-ci.sh`, whose commands they do not read. A third copy leaves out that one call; the two rules judge the rest of
the script there. SCN-639 is not assessed for any copy of the Azure DevOps task's script, because it does not judge a
script that names a program through a variable, as `scan.sh` does for the installed binary.

The pinning rules SCN-626, SCN-636, SCN-646 and SCN-656 judge only jobs that run an agent. None of these pipelines
runs one, so the self-scan is not evidence that their images are pinned.

The same test also scans six directories with the CLI, each as a repository of its own and with the rules the binary
runs: `integrations/ci`, the four wrapper directories and `docs/ci`. The binary does not read the four systems' pipeline
files, so this scan does not assess them; only the rule-test harness runs the four families.

No rule of SCN-621 to SCN-659 reports a finding on the four recipes, the GitLab CI/CD component template and the packed CircleCI orb, a positive control in each unit yields its expected findings, and the CLI scan of the six directories reports nothing above info. <!-- claim: CLM-ci-wrapper-selfscan -->
A rule listed above as not assessed reports no finding because it did not judge the file; that is not a clean result.
The test is a required test (`testdata/required-tests.yaml`) and runs in the `self-scan` job of `ci.yml`.

## AppSec SARIF uploads

Cortex Cloud and Prisma Cloud upload recipes document the current source-position incompatibility and have not been run against a tenant. <!-- claim: CLM-appsec-index -->

- [Cortex Cloud](cortex-cloud.md)
- [Prisma Cloud](prisma-cloud.md)

### AppSec vendor references

Documentary backing for vendor prerequisites, finding placement, upload limits and the Jenkins `catchError` step; tenant and hosted CI behaviour remains unverified. <!-- claim: CLM-appsec-vendor-scope -->

- Cortex Cloud: [collector setup, Application Security add-on and repository prerequisites](https://cortex-docs.paloaltonetworks.com/application-security/application-security/onboard-data-sources/ingest-third-party-data-sources/generic-3rd-party-appsec-collector).
- Cortex Cloud: [CI upload request and 10 MB limit](https://cortex-docs.paloaltonetworks.com/application-security/application-security/onboard-data-sources/ingest-third-party-data-sources/generic-3rd-party-appsec-collector/upload-findings-from-ci-cd-pipelines).
- Cortex Cloud: [SARIF fields and Code Weaknesses mapping](https://cortex-docs.paloaltonetworks.com/application-security/application-security/onboard-data-sources/ingest-third-party-data-sources/generic-3rd-party-appsec-collector/references/reference-b-sarif-format-and-mapping).
- Prisma Cloud: [SARIF ingestion, repository onboarding and Providers permission](https://docs.prismacloud.io/content-collections/application-security/get-started/connect-code-and-build-providers/third-party-ingestion/sarif-ingestion).
- Prisma Cloud: [3rd Party Weaknesses](https://docs.prismacloud.io/content-collections/application-security/risk-management/monitor-and-manage-code-build/third-party-ingest-manage).
- Jenkins: [`catchError` step](https://www.jenkins.io/doc/pipeline/steps/workflow-basic-steps/).
