# Bitbucket Scan pipe

Apache-2.0 packaging and Code Insights adapter for scan-engine §10.6 and ADR 0028.
Uses the root module's schema and secret redactor; no new dependencies.

For prototype packaging, set `SECRUNA_CI_IMAGE` to the verified release reference
`ghcr.io/secruna/secruna-ci@sha256:<64 lowercase hexadecimal characters>`, then run
`python3 integrations/bitbucket-pipe/render.py > Dockerfile` in a staging directory.
Build `./integrations/bitbucket-pipe` with `tools/go build`, `CGO_ENABLED=0` and the
release's target GOOS/GOARCH, placing the executable at `secruna-bitbucket` in the
repository-root build context. Pass the rendered Dockerfile to the image builder.
Verified release pins, per-platform builds, container validation, real-platform
verification and publication are still outstanding. Do not publish this template.

Set inputs through pipe variables:

- `PATH_ARG`: one path, default `.`; keep the checkout as the working directory.
- `FAIL_ON`: `critical`, `high` (default), `medium`, `low`, or `none`.
- `BASELINE`: optional repository-relative baseline path, empty by default.
- `ARGS`: whitespace-separated `--deterministic`, `--strict`, or `--today=YYYY-MM-DD`.
  Do not use shell quoting, expansion, or flags that override repository/base/output/network settings.
- `CODE_INSIGHTS`: `true` (default) or `false`.

For pull-request pipelines, supply `BITBUCKET_PR_ID` and
`BITBUCKET_PR_DESTINATION_COMMIT`, including the destination commit in the local
checkout. For reporting, supply `BITBUCKET_WORKSPACE`, `BITBUCKET_REPO_SLUG` and
`BITBUCKET_COMMIT`. Budget the pipeline step for both Git extraction and scanning.
Treat scan exit 1/2 as failure and reporting failure after scan exit 0 as exit 2.

Authentication reference (verified 2026-12-02): [Atlassian Code Insights — Authentication](https://support.atlassian.com/bitbucket-cloud/docs/code-insights/).
Send `http://api.bitbucket.org/2.0/repositories/{workspace}/{repo}/commit/{commit}/reports/{report-id}`
through `http://host.docker.internal:29418`; the pipeline proxy supplies authentication.
Supply no user credential or OIDC token. See the pipe row in `PRIVACY.md` for payload fields.
This transport closes ADR 0028 open point 2 (design notes, private: bitbucket-pipelines).

Run `sh integrations/ci/test/bitbucket_pipe_test.sh local` for the real local scanner,
shipped helper and recording proxy. On Linux, run the same command with
`container LOCAL_PIPE_IMAGE` for an already-built pipe image (no pull). The container
harness uses host networking solely to reach its loopback recording proxy. Only the
test executable contains recording-address routing; never package it into the pipe.
