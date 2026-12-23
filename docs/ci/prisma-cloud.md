# Prisma Cloud SARIF upload (prototype)

This recipe follows the vendor's documentation and has not been run against a tenant. <!-- claim: CLM-appsec-qualification -->

Positionless findings currently prevent collector acceptance: the fresh corpus scan contains SCN-101 at `.claude/settings.json` without `region.startLine`. <!-- claim: CLM-appsec-gap -->

The published example passes the tested required-field subset; this does not establish general compatibility or full SARIF schema validity. <!-- claim: CLM-appsec-evidence -->

Prerequisites from the [vendor documentation](https://docs.prismacloud.io/content-collections/application-security/get-started/connect-code-and-build-providers/third-party-ingestion/sarif-ingestion): an onboarded repository, Application Security access under the applicable licence or add-on, Providers Create or Update permission and an API authentication token. <!-- claim: CLM-appsec-prisma-cloud-prerequisites -->

The vendor documentation places accepted findings among SAST code weaknesses under 3rd Party Weaknesses. <!-- claim: CLM-appsec-prisma-cloud-mapping -->

The snippets specify `POST <API URL>/code/api/v2/uploads/uploadSarifFile` with `x-redlock-auth` authentication and multipart fields `file`, `repositoryId` and `fileName`. <!-- claim: CLM-appsec-prisma-cloud-endpoint -->

Limit each upload to 10 MB and confirm the tenant's current upload limit before use. <!-- claim: CLM-appsec-upload-limit -->

Use `--output sarif --sarif-split DIR` to write one file per repository, then upload each resulting file separately and check its size; splitting does not reduce a single-repository report, even when it exceeds 10 MB. <!-- claim: CLM-appsec-limits -->

User-scope findings are excluded from SARIF by default. <!-- claim: CLM-appsec-user -->

Insert one of the following fragments after the existing `secruna scan --output sarif=secruna-reports/scan.sarif` step, retaining its scan failure policy and using an existing report in the same workspace. <!-- claim: CLM-appsec-placement -->

Provide POSIX shell and curl 7.87.0 or later; the upload command uses HTTPS with TLS 1.2 or later and fails on transport errors and every non-2xx response, including redirects. <!-- claim: CLM-appsec-runtime -->

Run the upload only in a trusted pipeline with a trusted HTTPS API URL; withhold credentials from untrusted pull requests and disable shell tracing. <!-- claim: CLM-appsec-trust -->

Set `API_URL` to the tenant API base URL without a trailing slash and `REPOSITORY_ID` to the onboarded repository identifier; bind `PRISMA_TOKEN` from GitHub Actions secrets, a masked and protected GitLab CI variable or the Jenkins Secret Text credential `prisma-token`. <!-- claim: CLM-appsec-prisma-cloud-credentials -->

## GitHub Actions

```yaml
steps:
  - name: Upload SARIF
    shell: sh
    env:
      API_URL: ${{ vars.API_URL }}
      REPOSITORY_ID: ${{ vars.REPOSITORY_ID }}
      PRISMA_TOKEN: ${{ secrets.PRISMA_TOKEN }}
    run: |
      set +x
      set -eu
      status=$(curl --fail --silent --show-error --proto '=https' --tlsv1.2 --max-time 120 --request POST --output /dev/null --write-out '%{http_code}' --header @- --form 'file=@secruna-reports/scan.sarif' --form-string "repositoryId=$REPOSITORY_ID" --form-string 'fileName=scan.sarif' --url "$API_URL/code/api/v2/uploads/uploadSarifFile" <<EOF
      x-redlock-auth: $PRISMA_TOKEN
      EOF
      )
      case "$status" in 2??) ;; *) exit 1 ;; esac
```

## GitLab CI

```yaml
script:
  - |
    set +x
    set -eu
    status=$(curl --fail --silent --show-error --proto '=https' --tlsv1.2 --max-time 120 --request POST --output /dev/null --write-out '%{http_code}' --header @- --form 'file=@secruna-reports/scan.sarif' --form-string "repositoryId=$REPOSITORY_ID" --form-string 'fileName=scan.sarif' --url "$API_URL/code/api/v2/uploads/uploadSarifFile" <<EOF
    x-redlock-auth: $PRISMA_TOKEN
    EOF
    )
    case "$status" in 2??) ;; *) exit 1 ;; esac
```

## Jenkins

```groovy
stage('Upload SARIF') {
  steps {
    withCredentials([string(credentialsId: 'prisma-token', variable: 'PRISMA_TOKEN')]) {
      sh '''
set +x
set -eu
status=$(curl --fail --silent --show-error --proto '=https' --tlsv1.2 --max-time 120 --request POST --output /dev/null --write-out '%{http_code}' --header @- --form 'file=@secruna-reports/scan.sarif' --form-string "repositoryId=$REPOSITORY_ID" --form-string 'fileName=scan.sarif' --url "$API_URL/code/api/v2/uploads/uploadSarifFile" <<EOF
x-redlock-auth: $PRISMA_TOKEN
EOF
)
case "$status" in 2??) ;; *) exit 1 ;; esac
'''
    }
  }
}
```
