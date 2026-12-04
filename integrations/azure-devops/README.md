# Azure DevOps extension

Apache-2.0 distribution wrapper; design: ADR 0028 level 2 and FR-2.18.
Scan decisions belong in the binary. Runtime imports are Node built-ins and the
pinned `azure-pipelines-task-lib`; packaging uses the pinned development tool `tfx-cli`.

The target agents are Linux and macOS with Node 20, POSIX sh, Git, curl and tar.
Windows is untested until the platforms job covers it.

Task inputs: `path` is one scan path (default `.`); `failOn` is a severity;
`format` is a comma-separated selection of json, sarif, md and junit;
`baseline` is a repository-relative baseline; `version` selects the bundled
release only. `args` accepts whitespace-separated `--deterministic`, `--today
YYYY-MM-DD`, `--scope repo`, `--min-severity SEVERITY` and `--rule SCN-NNN`.
There is no shell quoting syntax. JUnit and Markdown are always requested.

For PR builds, use a checkout containing the merge commit and its first parent
(for example `fetchDepth: 2`). The base helper extracts configuration from that
parent. Set `advancedSecurity: true` to request SARIF, then add a separate
`AdvancedSecurity-Publish@1` step with `condition: always()` and
`inputs.sarifsInputDirectory: $(SecrunaSarifDirectory)`. This requires Advanced
Security on the organisation; this extension does not enable that service.

Local packaging from the repository root:

```sh
node integrations/azure-devops/package.cjs .cache/azure-extension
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
dependencies required): build the scanner with `tools/go build -o
.cache/secruna ./cmd/secruna`, then run `bash
integrations/ci/test/azure_task_test.sh .cache/secruna`. The harness uses a local
archive and a curl fixture, never a release service. Dependency licence and platform
checks are still outstanding.
