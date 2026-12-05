# Bitbucket Scan pipe

Apache-2.0 packaging of `secruna scan` for Bitbucket Pipelines, with a Code Insights report and annotations.
Uses the root module's schema and secret redactor; no new dependencies.

For prototype packaging, set `SECRUNA_CI_IMAGE` to the verified release reference
`ghcr.io/secruna/secruna-ci@sha256:<64 lowercase hexadecimal characters>`, then run
`python3 integrations/bitbucket-pipe/render.py > Dockerfile` in a staging directory.
Build `./integrations/bitbucket-pipe` with `tools/go build`, `CGO_ENABLED=0` and the
release's target GOOS/GOARCH, placing the executable at `secruna-bitbucket` in the
repository-root build context. Pass the rendered Dockerfile to the image builder.
Render the catalogue metadata the same way: set `SECRUNA_PIPE_IMAGE` to
`secruna/scan-pipe:<version>@sha256:<64 lowercase hexadecimal characters>` and run
`python3 integrations/bitbucket-pipe/render.py --pipe-yml > pipe.yml`; the committed `pipe.yml`
names only a placeholder image and is not published as is.
Verified release pins, per-platform builds, container validation, real-platform
verification and publication are still outstanding. Do not publish this template.

Set inputs through pipe variables:

- `PATH_ARG`: one path, default `.`; keep the checkout as the working directory.
- `FAIL_ON`: `critical`, `high` (default), `medium`, `low`, or `none`.
- `FORMAT`: comma-separated report files among `sarif` (default), `json` and `md`, written to
  `secruna-reports/scan.<ext>` in the clone (declare `secruna-reports/**` as step artifacts to keep them).
  An empty value writes none. The Markdown report always goes to the job log.
- `BASELINE`: optional repository-relative baseline path, empty by default.
- `ARGS`: whitespace-separated `--deterministic`, `--strict`, or `--today=YYYY-MM-DD`.
  Do not use shell quoting, expansion, or flags that override repository/base/output/network settings.
- `CODE_INSIGHTS`: `true` (default) or `false`.

The pipe has no `version` variable: the image tag selects the release, and the image carries that release's
binary only.

For pull-request pipelines, Bitbucket supplies `BITBUCKET_PR_ID` and
`BITBUCKET_PR_DESTINATION_COMMIT`. When the destination commit is not in the clone, the helper fetches that one
commit from `origin`. For reporting, Bitbucket supplies `BITBUCKET_WORKSPACE`, `BITBUCKET_REPO_SLUG` and
`BITBUCKET_COMMIT`. Treat scan exit 1/2 as failure and reporting failure after scan exit 0 as exit 2.

Authentication (Atlassian documentation verified 2026-12-02:
[Code Insights](https://support.atlassian.com/bitbucket-cloud/docs/code-insights/)): the pipe sends
`http://api.bitbucket.org/2.0/repositories/{workspace}/{repo}/commit/{commit}/reports/{report-id}`
through `http://host.docker.internal:29418`; the pipeline proxy supplies authentication.
Supply no user credential or OIDC token. See the pipe row in `PRIVACY.md` for destinations and payload fields.

Annotations carry the rule id and title, redacted and cut to 450 bytes, the path and the line; the
finding message, which may quote configuration, stays in the job log and the report files.

Run `sh integrations/ci/test/bitbucket_pipe_test.sh local` for the real local scanner,
shipped helper and recording proxy. On Linux, run the same command with
`container LOCAL_PIPE_IMAGE` to run the image's `pipe.sh` with its shell and `git` (no pull;
`--network=none`). That mode puts the test's own scanner build and recording reporter first on
`PATH`, so it does not test the image's packaged `secruna`, `secruna-bitbucket` or entrypoint. The recording proxy is served over in-memory connections inside the test
reporter, so no port is bound. Only the test executable contains this routing; never package it into the pipe.
