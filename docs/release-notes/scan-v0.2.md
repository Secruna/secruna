# Secruna Scan v0.2 release notes

Scan v0.2 has not been released. These notes describe what the `secruna` binary built from this source offers,
what it does not offer yet, and the measurements recorded so far. Each command in a console example of the linked user
pages runs in the docs test `docs/scan/examples_test.go`, on macOS and Linux; commands named only in the text are not
run.

## What the binary offers

- `secruna scan --compare PREVIOUS.json` lists new, fixed, changed and unchanged findings against a saved result;
  `--fail-on-new` counts only new findings for `--fail-on` ([Comparing, merging and rendering](../scan/reports.md)).
  <!-- claim: CLM-scan-compare-exit -->
  `--compare` alone does not change the exit code.
- `secruna report merge A.json B.json … -o merged.json` merges results, such as `--scope user` results of several
  machines, into one result with a per-unit roll-up; `secruna report --format md|html` renders a saved result.
- `secruna report --format pdf SCAN.json` renders the assessment report with Typst 0.14 or 0.15 on `PATH`, as a
  prototype: the PDF output has not been verified with a real Typst in CI.
  <!-- claim: CLM-report-pdf-no-typst -->
  Without Typst on `PATH`, `secruna report --format pdf` exits 2 and writes no file.
- Custom rules in `.secruna/rules/` with the schema of the built-in rules, and `secruna rules test` for their test
  cases ([Custom rules](../scan/custom-rules.md)).
- `secruna feed status` and `secruna feed update` for the signed known-bad feed; the feed format is published and
  entries are contributed by pull request ([Known-bad feed](../scan/feed.md)).
- Windows 10 22H2 and later and Windows 11 (x86_64) stay tier 2 for Scan until the Scan suites have passed on a
  hosted Windows runner.
  <!-- claim: CLM-windows-scan-gate -->
  A failure of the Scan rule-fixture, end-to-end or corpus tests in the Windows job fails the job that the release workflow needs.
  The [README](../../README.md#windows-support) lists the remaining Windows gaps.

## Not yet available in the binary

The following parts of Scan v0.2 exist in the source code, but `secruna scan` does not accept their flags yet, so
the user guide documents no command for them:

1. Organisation mode (scanning the repositories of a GitHub organisation, the minimum token permissions and the
   `unsupported_in_mode` list).
2. MCP introspection (the tool lists of configured MCP servers).
3. The lock file `secruna.lock` and its verification.
4. `--emit-policy` (a starter Guard policy from a scan).

The binary runs the 46 rules of the catalogue release `scan-0.1` (`secruna rules list`). The 31 rules of the
release `scan-0.2`, among them SCN-510 to SCN-513 for MCP tool descriptions and the lock, have
[rule pages](../scan/rules/README.md) but are not active in this binary.

## Performance of organisation mode

<!-- claim: CLM-scan-org-bench-simulated -->
In the simulated benchmark `bench-org-300`, the organisation-mode library scanned 300 repositories in 4m30.75s of simulated time with 1005 requests, within the budget of 15 minutes.

The simulator, the settings and the command are in the evidence page
[scan-v0.2-performance.md](scan-v0.2-performance.md). The binary does not offer organisation mode yet, so the
figure is not a measurement of a command a user can run.

Real organisation of 20 repositories: Pending. The figures are entered here once the run is recorded in
`docs/claims-evidence/org-mode-<date>.md`; it needs organisation mode in the binary.

## Client versions

The rule fixtures were written against the vendor documentation of the clients, not against recorded installed
client versions; the [client compatibility page](../compatibility.md) records no passing run of an installed client
yet. Scan records the versions of installed clients only with `--detect-versions`.

## Known gaps

1. The four features above are not available in the binary, and the 31 rules of `scan-0.2` are not active.
2. The real-organisation figures are pending (above).
3. The PDF report is a prototype whose output has not been verified with a real Typst in CI.
4. The docs test runs `secruna feed update` only without a connection, where it is refused; it does not run a download.
5. The rule page of SCN-513 names options of `secruna scan` and a command to update the lock that the binary does not
   have.
6. Windows: the Scan suites have not yet passed on a hosted runner, and the docs test does not run on Windows.

[Scan user guide](../scan/README.md) · [What Scan cannot see](../scan/limits.md) · [Changelog](../../CHANGELOG.md)
