# GitLab Scan component prototype

Apache-2.0 packaging; no scan decisions belong here. Design: scan-engine §10.6 and
ADR 0028 level 2. Use only the scanner and shipped `secruna-pr-base` helper at runtime;
Python's standard library is needed for release rendering, not inside the CI job.

`templates/scan.yml` is an **unrendered release source**, not an installable component.
`digests.json` is intentionally empty here. The release generator `tools/gen/ciwrappers` writes its own
tree with the version-to-`sha256:<64 hex>` mapping of a verified release image, and `package.sh` there
runs the container tests before it packs that tree; both precede the platform trial and publication. Test mappings are synthetic and provide no release provenance.
Follow tech-stack §8 and SDL §4 for signature identity, provenance, SBOM and pin verification;
`render.py` only validates mapping syntax and membership, not those trust requirements.

Release preparation, after verification:

```sh
python3 integrations/gitlab-component/render.py 0.2.0 > release/templates/scan.yml
```

Create the release staging directory first. The optional second argument is a verified
mapping JSON file; without it the renderer reads `digests.json`. Publish the rendered
`templates/scan.yml` only after the owner approves catalogue publication.

Proposed consumer example after publication (replace the component revision with its
reviewed immutable commit; this placeholder is not a published revision):

```yaml
include:
  - component: gitlab.com/secruna/scan/scan@<reviewed-component-commit>
    inputs:
      stage: test
      path: .
      fail-on: high
      format: table
      baseline: ''
      version: '0.2.0'
      args: '--strict --no-color'
      sarif-report: false
```

Input contract: `stage` defaults to `test`; `path` is passed to the scanner as one argument,
without word splitting (default `.`); the scanner requires a directory inside a git work tree.
A subdirectory limits the scan to files below it: agent configuration at the root of the
repository, such as `.claude/settings.json`, is then not read. Keep `.` to scan the repository.
`fail-on` accepts critical/high/medium/low/none (default high). `format` selects stdout
(table/md/json, default table). Markdown, JSON and Code Quality are requested independently.
`baseline` is optional and passed as one argument; in merge requests the helper reads it
from the base commit, so it must name a file in the repository there.
`version` must occur in the rendered mapping. `args` is whitespace-separated, with no shell
quoting or glob expansion; this prototype accepts only `--strict`, `--deterministic`,
`--no-color`, `--verbose`, and `--experimental`. Other options require a separate design
change, particularly options overriding scan configuration, outputs or base protection.
Path, baseline and args longer than 8192 characters are refused with exit 2; the helper
imposes its own baseline limit. `sarif-report` is a boolean, default false. The job
timeout is ten minutes. The job refuses to run (exit 2) when `secruna-reports` in the
checkout is a symbolic link, or when an earlier report there cannot be removed.

The job ends with the exit code of the scan: 0, 1 for findings at or above `fail-on`, 2 for a
usage error, 3 when a report cannot be written (no report is kept then). A scanner that cannot
start or is killed fails the job with the code of the shell, such as 127 or 137.

ADR 0028 S2 specifies Code Quality in merge requests on Free, Premium and Ultimate;
S3 specifies SARIF reports on Ultimate. The minimum GitLab version and self-managed
support are still to be confirmed. No live GitLab validation has been performed. Enable merge-request pipelines and
provide the base commit in the checkout for offline tests. The job uses the runner's
`CI_MERGE_REQUEST_DIFF_BASE_SHA`; never supply secrets as component inputs.

Run `bash integrations/ci/test/gitlab_component_test.sh` for the local scanner contract.
On the authorized release runner, pass `container` and the verified CI image by digest
as the two arguments. Container mode uses `--pull=never --network=none`; preload the image
through the release verification process. `TestWrapperSelfScan` in `integrations/ci/test` runs
the GitLab CI rules over the source template with the rule-test harness; the `secruna` binary
of this version does not run these rules. The self-scan and its limits are described in
[docs/ci](../../docs/ci/README.md#self-scan-of-the-wrappers).
