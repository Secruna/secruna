# Cortex Cloud SARIF upload (prototype)

This recipe follows the vendor's documentation and has not been run against a tenant. <!-- claim: CLM-appsec-qualification -->

The fragments were tested offline with a stand-in for curl; they have not been run on GitHub Actions, GitLab CI or Jenkins, and the URL encoding, multipart format and TLS behaviour of curl were not tested. <!-- claim: CLM-appsec-offline -->

Positionless findings currently prevent collector acceptance: the fresh corpus scan contains SCN-101 at `.claude/settings.json` without `region.startLine`. <!-- claim: CLM-appsec-gap -->

The published example passes the tested required-field subset; this does not establish general compatibility or full SARIF schema validity. <!-- claim: CLM-appsec-evidence -->

Prerequisites from the [vendor documentation](https://cortex-docs.paloaltonetworks.com/application-security/application-security/onboard-data-sources/ingest-third-party-data-sources/generic-3rd-party-appsec-collector): Cortex Cloud with the Application Security licence add-on, an onboarded active repository and a Generic 3rd Party AppSec Collector providing an API URL, Token ID and API token. <!-- claim: CLM-appsec-cortex-cloud-prerequisites -->

The vendor documentation places accepted findings among SAST code weaknesses in the Code Weaknesses table. <!-- claim: CLM-appsec-cortex-cloud-mapping -->

The snippets specify `POST <API URL>?repository_id=<id>&branch=<branch>` with `x-crtx-auth-id` and `Authorization` headers and the SARIF file as the JSON body. <!-- claim: CLM-appsec-cortex-cloud-endpoint -->

Limit each upload to 10 MB and confirm the tenant's current upload limit before use. <!-- claim: CLM-appsec-upload-limit -->

Use `--output sarif --sarif-split DIR` to write one file per repository, then upload each resulting file separately and check its size; splitting does not reduce a single-repository report, even when it exceeds 10 MB. <!-- claim: CLM-appsec-limits -->

To upload a file of a split report, run the fragment once per file and replace `secruna-reports/scan.sarif` with the path of that file. <!-- claim: CLM-appsec-cortex-cloud-split -->

User-scope findings are excluded from SARIF by default. <!-- claim: CLM-appsec-user -->

Insert one of the following fragments after the existing `secruna scan --output sarif=secruna-reports/scan.sarif` step, retaining its scan failure policy and using an existing report in the same workspace. <!-- claim: CLM-appsec-placement -->

Create the report directory with `mkdir -p secruna-reports` before the scan; `secruna scan` does not create the directory of an output file. <!-- claim: CLM-appsec-directory -->

A scan with findings at or above `--fail-on` exits 1, which by default ends the job before the upload: the GitHub Actions fragment therefore runs under `if: ${{ !cancelled() }}`, and in GitLab CI the scan entry of the same `script` must store the status in `scan_status` as shown below, with the fragment as the last entry, so that the job still ends with the scan's exit status. <!-- claim: CLM-appsec-status -->

In Jenkins, wrap the scan step in `catchError(buildResult: 'FAILURE', stageResult: 'FAILURE')`, so that the upload stage runs and the build still fails. <!-- claim: CLM-appsec-jenkins -->

Provide POSIX shell and curl 7.87.0 or later; the upload command uses HTTPS with TLS 1.2 or later and fails on transport errors and every non-2xx response, including redirects. <!-- claim: CLM-appsec-runtime -->

Run the upload only in a trusted pipeline with a trusted HTTPS API URL; withhold credentials from untrusted pull requests and disable shell tracing. <!-- claim: CLM-appsec-trust -->

Set `API_URL` and `REPOSITORY_ID` as trusted CI variables; bind `CORTEX_TOKEN_ID` and `CORTEX_TOKEN` from GitHub Actions secrets, masked and protected GitLab CI variables or Jenkins Secret Text credentials `cortex-token-id` and `cortex-token`. <!-- claim: CLM-appsec-cortex-cloud-credentials -->

The Cortex snippets use the pull-request source branch when available and otherwise the CI branch name; use the standard branch or pull-request checkout in GitHub Actions, GitLab CI or Jenkins Multibranch Pipeline, and do not use these fragments for tag or custom-ref scans. <!-- claim: CLM-appsec-cortex-cloud-branch -->

## GitHub Actions

```yaml
steps:
  - name: Upload SARIF
    if: ${{ !cancelled() }}
    shell: sh
    env:
      API_URL: ${{ vars.API_URL }}
      REPOSITORY_ID: ${{ vars.REPOSITORY_ID }}
      BRANCH: ${{ github.head_ref || github.ref_name }}
      CORTEX_TOKEN_ID: ${{ secrets.CORTEX_TOKEN_ID }}
      CORTEX_TOKEN: ${{ secrets.CORTEX_TOKEN }}
    run: |
      set +x
      set -eu
      : "${BRANCH:?Missing branch}"
      status=$(curl --fail --silent --show-error --proto '=https' --tlsv1.2 --max-time 120 --request POST --output /dev/null --write-out '%{http_code}' --header @- --header 'Content-Type: application/json' --data-binary @secruna-reports/scan.sarif --url-query "repository_id=$REPOSITORY_ID" --url-query "branch=$BRANCH" --url "$API_URL" <<EOF
      x-crtx-auth-id: $CORTEX_TOKEN_ID
      Authorization: $CORTEX_TOKEN
      EOF
      )
      case "$status" in 2??) ;; *) exit 1 ;; esac
```

## GitLab CI

```sh
secruna scan --output sarif=secruna-reports/scan.sarif || scan_status=$?
```

```yaml
script:
  - |
    set +x
    set -eu
    BRANCH=${CI_MERGE_REQUEST_SOURCE_BRANCH_NAME:-${CI_COMMIT_BRANCH:-}}
    : "${BRANCH:?Missing branch}"
    status=$(curl --fail --silent --show-error --proto '=https' --tlsv1.2 --max-time 120 --request POST --output /dev/null --write-out '%{http_code}' --header @- --header 'Content-Type: application/json' --data-binary @secruna-reports/scan.sarif --url-query "repository_id=$REPOSITORY_ID" --url-query "branch=$BRANCH" --url "$API_URL" <<EOF
    x-crtx-auth-id: $CORTEX_TOKEN_ID
    Authorization: $CORTEX_TOKEN
    EOF
    )
    case "$status" in 2??) ;; *) exit 1 ;; esac
    exit "${scan_status:-0}"
```

## Jenkins

```groovy
stage('Upload SARIF') {
  steps {
    withCredentials([string(credentialsId: 'cortex-token-id', variable: 'CORTEX_TOKEN_ID'), string(credentialsId: 'cortex-token', variable: 'CORTEX_TOKEN')]) {
      sh '''
set +x
set -eu
BRANCH=${CHANGE_BRANCH:-${BRANCH_NAME:-}}
: "${BRANCH:?Missing branch}"
status=$(curl --fail --silent --show-error --proto '=https' --tlsv1.2 --max-time 120 --request POST --output /dev/null --write-out '%{http_code}' --header @- --header 'Content-Type: application/json' --data-binary @secruna-reports/scan.sarif --url-query "repository_id=$REPOSITORY_ID" --url-query "branch=$BRANCH" --url "$API_URL" <<EOF
x-crtx-auth-id: $CORTEX_TOKEN_ID
Authorization: $CORTEX_TOKEN
EOF
)
case "$status" in 2??) ;; *) exit 1 ;; esac
'''
    }
  }
}
```
