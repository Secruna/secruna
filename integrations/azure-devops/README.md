# Azure DevOps extension

Apache-2.0 distribution wrapper; design: ADR 0028 level 2 and FR-2.18.
Scan decisions belong in the binary. Runtime imports are Node built-ins and the
pinned `azure-pipelines-task-lib`; packaging uses the pinned development tool `tfx-cli`.

The target agents are Linux and macOS with Node 20, POSIX sh, Git, curl and tar.
Windows agents are untested; until the platforms job covers them, the task
refuses to run there and fails.

Task inputs: `path` is one scan path (default `.`); `failOn` is a severity;
`format` is a comma-separated selection of json, sarif, md and junit;
`baseline` is a repository-relative baseline path (an absolute path, a `..`
segment or a leading `-` is refused); `version` selects the bundled release only.
`args` accepts whitespace-separated `--deterministic`, `--today YYYY-MM-DD` and
`--scope repo`; flags that narrow the failure threshold or the evaluated rules
are refused. There is no shell quoting syntax. JUnit and Markdown are always
requested.

The installer, Git and the scanner receive only the listed environment variables of
the job: `PATH`, `HOME`, `TMPDIR`, `BUILD_REASON`, `BUILD_SOURCEVERSION`, the
`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY` settings in either case,
`CURL_CA_BUNDLE`, `SSL_CERT_FILE`, `SSL_CERT_DIR` and `GIT_SSL_CAINFO`. Other
pipeline variables, including `GIT_*` settings, have no effect on them.

For PR builds, use a checkout containing the merge commit and its first parent
(for example `fetchDepth: 2`). The base helper extracts configuration from that
parent. A pull-request build whose source version is not a merge commit is refused.
Set `advancedSecurity: true` to request SARIF: the task copies it as
`secruna-*.sarif` into `$(Build.ArtifactStagingDirectory)/CodeAnalysisLogs`,
the default input directory of `AdvancedSecurity-Publish@1`, and sets
`SecrunaSarifDirectory` to a directory holding only this run's SARIF. Add a
separate `AdvancedSecurity-Publish@1` step with `condition: always()`. This
requires Advanced Security on the organisation; this extension does not enable
that service.

Local packaging from the repository root (the optional second argument names a
release file with `version` and `checksums`; without it the unprovisioned
`release.json` is used):

```sh
node integrations/azure-devops/package.cjs .cache/azure-extension [release.json]
cd .cache/azure-extension
../../integrations/azure-devops/node_modules/.bin/tfx extension create --manifest-globs vss-extension.json --output-path extension.vsix
```

The packager copies production dependencies with their licence files, removes
package lifecycle scripts from the staging copy, and renders the shared installer
template and helper. `release.json` is intentionally unprovisioned. The release process must
supply a verified release version and checksum lines before production use.
Packaging an unprovisioned extension is possible; running its task is refused.
Catalogue publication and real-platform verification are not done yet.

Offline integration check (Bash, Python 3, Node, Git, tar and the installed pinned
dependencies required): `make test-azure`, which `make check` runs. The harness uses a local
archive and a curl fixture, never a release service. Dependency licence and platform
checks are still outstanding.
