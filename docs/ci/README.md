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
Invalid PR bases are refused, including CircleCI's missing `base-branch` parameter. <!-- claim: CLM-ci-recipe-bases -->
Reports belong under `secruna-reports/`; retain them even after a failed scan and restrict artefact access.
Use a fresh checkout for each job, sufficient Git history, and a writable checkout for the image's non-root user.
The baseline path in these recipes is `.secruna/baseline.json`; adjust it in both the helper and fixture tests if needed.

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
This version of Scan does not read GitLab CI, Azure Pipelines, Bitbucket Pipelines or CircleCI configuration files,
so a scan of the rendered recipes is not assessed: its empty result is not evidence about the recipes.

## AppSec SARIF uploads

Cortex Cloud and Prisma Cloud upload recipes document the current source-position incompatibility and have not been run against a tenant. <!-- claim: CLM-appsec-index -->

- [Cortex Cloud](cortex-cloud.md)
- [Prisma Cloud](prisma-cloud.md)

### AppSec vendor references

Documentary backing for vendor prerequisites, finding placement and upload limits; tenant behaviour remains unverified. <!-- claim: CLM-appsec-vendor-scope -->

- Cortex Cloud: [collector setup, Application Security add-on and repository prerequisites](https://cortex-docs.paloaltonetworks.com/application-security/application-security/onboard-data-sources/ingest-third-party-data-sources/generic-3rd-party-appsec-collector).
- Cortex Cloud: [CI upload request and 10 MB limit](https://cortex-docs.paloaltonetworks.com/application-security/application-security/onboard-data-sources/ingest-third-party-data-sources/generic-3rd-party-appsec-collector/upload-findings-from-ci-cd-pipelines).
- Cortex Cloud: [SARIF fields and Code Weaknesses mapping](https://cortex-docs.paloaltonetworks.com/application-security/application-security/onboard-data-sources/ingest-third-party-data-sources/generic-3rd-party-appsec-collector/references/reference-b-sarif-format-and-mapping).
- Prisma Cloud: [SARIF ingestion, repository onboarding and Providers permission](https://docs.prismacloud.io/content-collections/application-security/get-started/connect-code-and-build-providers/third-party-ingestion/sarif-ingestion).
- Prisma Cloud: [3rd Party Weaknesses](https://docs.prismacloud.io/content-collections/application-security/risk-management/monitor-and-manage-code-build/third-party-ingest-manage).
