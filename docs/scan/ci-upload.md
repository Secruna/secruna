# Upload scan results from CI

Configure a CI trust rule in Control for the repository and ref before using OIDC enrolment.
Use a release containing the workload identity flags; check `secruna scan --help`.

```sh
secruna scan --upload --upload-required --workload-identity github --control-url https://control.example.com .
```

`github` requests an audience-bound job token using `ACTIONS_ID_TOKEN_REQUEST_URL` and
`ACTIONS_ID_TOKEN_REQUEST_TOKEN`. Grant the job `permissions: id-token: write`.
The audience is the Control HTTPS origin passed in `--control-url` (default `https://app.secruna.com`).

For the Scan Action, select the release containing this feature and configure:

```yaml
permissions:
  contents: read
  id-token: write
steps:
  - uses: actions/checkout@<full commit SHA>
    with:
      persist-credentials: false
  - uses: secruna/scan-action@<full commit SHA>
    with:
      version: <release containing workload identity>
      upload: true
      args: --control-url https://control.example.com
```

`upload` defaults to `false`; `true` adds `--upload --upload-required --workload-identity github`.
It is separate from `upload-sarif`, which needs `security-events: write`.

For GitLab, install the pinned Secruna binary in the job image and declare the audience explicitly:

```yaml
scan:
  id_tokens:
    SECRUNA_ID_TOKEN:
      aud: https://control.example.com
  script:
    - secruna scan --upload-required --workload-identity gitlab --control-url https://control.example.com .
```

Use `--workload-token-env VARIABLE` for a different GitLab token variable. For CI without OIDC,
configure a masked `SECRUNA_ENROLMENT_TOKEN` containing a Control enrolment token of kind `ci`,
then use `--workload-identity token`.

Explicit `--workload-identity auto` selects the sole available OIDC source. Both GitHub request
variables must be present, or the selected GitLab variable must be present. Missing, incomplete
or ambiguous sources are refused before networking. There is no fallback to another source or
an enrolment token after failure. Without workload identity, an unenrolled CI scan stays offline.

Each workload command generates a key in process memory and enrols afresh. It does not write
credentials to the keychain or a device file. Failed CI uploads are not queued. `--upload-required`
returns exit 3 on enrolment or upload failure; `--upload` alone warns and keeps the scan exit code.
Invalid identity configuration returns exit 2.

`secruna login --workload-identity ... --control-url ...` performs an enrolment check only.
Its credentials disappear when the process exits; subsequent scan commands must supply workload
identity again. Reusable sessions spanning commands are not implemented. Workload login does not
install Guard, schedule sync or change interactive enrolment.

CI tokens are sent only to the appropriate token/enrolment endpoints; diagnostic output omits
response bodies and token values. Uploads use the existing scan metadata projection.
