# Claims register

Every public statement about what Secruna does, measures or protects has one row in the table below, naming the
test, CI job or document that backs it (requirements NFR-0.14 and SEC-1; design notes, private: claims-register).
A statement that no row backs is removed from the text;
it is not softened here.

`tools/repo-checks claims` (`make claims`, job `ci / claims`) parses the table; text outside it is free. Each row
is tied to its texts by a marker such as `<!-- claim: CLM-… -->` beside the sentence. The check fails on a marker
without a row, a row without its markers, a backing that does not exist, a marked text that does not contain the
registered sentence, and a forbidden word in a scanned text. It does not find a statement that has no marker; review
of the text does.

| Id | Claim (exact sentence as published) | Where it appears | Backing | Kind | Since | Status |
|---|---|---|---|---|---|---|
| CLM-device-scan-signing | The key is read from the key store only when a scan upload is due. | CHANGELOG.md | test:internal/cli#TestUploadThroughDeviceClient | test | CB | active |
| CLM-hook-held-org | The hook denies a call that matches an organisation deny rule of the held bundle while Control is unreachable. | CHANGELOG.md | test:internal/guard/hook#TestHeldBundleOrgRuleDecidesWithControlDown | test | CB | active |
| CLM-held-sync-stage | `secruna sync` verifies the retained envelopes before it records their payload digests for the hook | CHANGELOG.md | test:internal/cli#TestSyncRuntimeHeldVerification | test | CB | active |
| CLM-held-cache-refusal | a cache miss refuses missing or corrupt staged documents. | CHANGELOG.md | test:internal/guard/compile/runtimecache#TestHeldStageCorruption | test | CB | active |
| CLM-linux-secret-service | A reachable key service that refuses access returns an error and the file is neither written nor read. | CHANGELOG.md | test:internal/platform/keychain#TestReachableServiceDoesNotFallBack | test | CB | active |
| CLM-scan-client-version-probes | Client version probing requires `--detect-versions`; the report records the executed path and detected version. | PRIVACY.md | test:internal/cli#TestDetectVersionsEndToEnd | test | S1 | active |
| CLM-scan-codex-user-exclusions | In user scope, Scan does not open Codex's `auth.json` file or `packages/` directory. | PRIVACY.md | test:internal/scan/discover#TestCodexAuthAndPackagesNeverOpened | test | S1 | active |
| CLM-ci-recipe-bases | In the offline recipe fixtures, every recipe exits 2 without a scan report when the PR base is empty, malformed or unknown, including CircleCI's missing `base-branch` parameter, and the GitLab recipe does the same for an external pull-request pipeline. | docs/ci/README.md | test:integrations/ci/test#TestRecipes | test | S1 | active |
| CLM-ci-recipe-baseline | In the offline recipe fixtures, a branch run applies `.secruna/baseline.json` from the checkout, and a PR run applies the copy at the base commit and reports an edit of the file as SCN-710. | docs/ci/README.md | test:integrations/ci/test#TestRecipes | test | S1 | active |
| CLM-ci-recipe-shell | The output combines this bootstrap with the same scan script extracted from the YAML recipe. | docs/ci/README.md | test:integrations/ci/test#TestRecipes | test | S1 | active |
| CLM-ci-recipe-pins | The renderer rejects missing or malformed release pins before emitting a recipe. | docs/ci/README.md | test:integrations/ci/test#TestRecipes | test | S1 | active |
| CLM-ci-recipe-fixtures | In the offline recipe fixtures, all four PR scripts exit 1 with SCN-701 and SCN-710 despite head suppressions, branch scripts exit 0, and both runs write Markdown, JSON and SARIF reports. | docs/ci/README.md | test:integrations/ci/test#TestRecipes | test | S1 | active |
| CLM-ci-recipe-installer | The shell bootstrap verifies the downloaded installer's SHA-256 before executing it. | docs/ci/README.md | test:integrations/ci/test#TestRecipes | test | S1 | active |
| CLM-ci-rule-fixtures | Every rule of the four families has at least three true-positive and three true-negative fixture cases, and each case yields exactly its expected findings in the rule-test harness. | docs/ci/README.md | test:internal/scan/rules#TestRules | test | S2 | active |
| CLM-ci-wrapper-selfscan | No rule of SCN-621 to SCN-659 reports a finding on the four recipes, the GitLab CI/CD component template and the packed CircleCI orb, a positive control in each unit yields its expected findings, and the CLI scan of the six directories reports nothing above info. | docs/ci/README.md | test:integrations/ci/test#TestWrapperSelfScan | test | S2 | active |
| CLM-pipe-egress | The Bitbucket pipe test fails when the Code Insights reporter dials any address other than `host.docker.internal:29418` or requests an authority other than `api.bitbucket.org`. | PRIVACY.md | test:integrations/bitbucket-pipe#TestPipe | test | S2 | active |
| CLM-pipe-redaction | The Bitbucket pipe sends secrets in Code Insights annotation text only in redacted form. | PRIVACY.md | test:integrations/bitbucket-pipe#TestRedactionCorpus | test | S2 | active |
| CLM-secruna-version-no-host | `secruna version` contacts no host. | PRIVACY.md | job:ci / egress | job | S1 | active |
| CLM-secruna-feed-update-hosts | `secruna feed update` requests the feed only from github.com, objects.githubusercontent.com and release-assets.githubusercontent.com; when `HTTPS_PROXY` is set, it connects to that proxy and asks it for connections to these hosts only. | PRIVACY.md; docs/scan/feed.md | test:internal/scan/feed#TestUpdateRefusesAnUnlistedRedirect | test | S1 | active |
| CLM-scan-no-host | On a device that is not enrolled in Control, `secruna scan` without `--workload-identity` contacts no host. | README.md; PRIVACY.md | job:ci / egress | job | S1 | active |
| CLM-scan-enrolled-upload | On an enrolled device `secruna scan` sends its upload projection to Control after every run, without a flag | CHANGELOG.md | job:ci / egress-enrolled | job | CB | active |
| CLM-control-device-egress | The Control request recording tests cover enrolment, key refresh, approval cancellation and logout state without transmitting a private key, and reject destinations outside the configured HTTPS origin. | PRIVACY.md | test:tools/repo-checks/egress#TestCommandCases | test | CB | active |
| CLM-no-telemetry | This pre-alpha CLI has no usage telemetry; `secruna feed update`, `secruna login` (including `--refresh-keys`) and `secruna logout` use the network as documented in PRIVACY.md. | README.md; PRIVACY.md | job:ci / egress | job | S1 | active |
| CLM-mcp-serve-no-host | `secruna mcp serve` contacts no host. | PRIVACY.md; docs/scan/README.md | job:ci / egress | job | S1 | active |
| CLM-claude-json-three-keys | Of `~/.claude.json`, Scan keeps only the top-level `mcpServers` and, for each project, `mcpServers` and `hasTrustDialogAccepted`; every other value is discarded without being stored. | PRIVACY.md | test:internal/scan/parse#TestClaudeJSONDiscards | test | S1 | active |
| CLM-quick-start-is-install-matrix | These commands are the sequence that the install matrix runs for the release installer. | README.md | test:tools/repo-checks/docs#TestQuickStartMatchesInstallMatrix | test | S1 | active |
| CLM-scan-no-execution | Scan does not execute hooks, scripts or MCP server commands found in scanned configuration. | docs/scan/README.md | test:tools/repo-checks/claims#TestScanNoExecution | test | S1 | active |
| CLM-scan-redaction-corpus | In the redaction corpus, Scan emits no fragment of eight or more secret characters in table, Markdown, JSON, SARIF, verbose output or MCP responses. | docs/scan/README.md | test:internal/cli#TestRedactionCorpus | test | S1 | active |
| CLM-scan-html-self-contained | The HTML report is self-contained: it holds no script and loads nothing from the network. | docs/scan/html-report.md | test:internal/scan/report#TestHTMLSelfContained | test | S2 | active |
| CLM-scan-html-escaped | File names, MCP server names and finding text from scanned files are escaped and shown as text, never as markup. | docs/scan/html-report.md | test:internal/scan/report#TestHTMLGolden | test | S2 | active |
| CLM-scan-html-redaction | In the redaction corpus, the HTML report holds no fragment of eight or more secret characters. | docs/scan/html-report.md | test:internal/scan/report#TestHTMLCorpus | test | S2 | active |
| CLM-scan-html-deterministic | Two renders of the same result are byte-identical. | docs/scan/html-report.md | test:internal/scan/report#TestHTMLDeterministic | test | S2 | active |
| CLM-scan-deterministic-output | With `--deterministic` and a fixed `--today`, the same corpus input produces byte-identical JSON and SARIF in the two checkout paths tested by CI. | docs/scan/README.md | job:ci / determinism | job | S1 | active |
| CLM-release-signature-verification | Each public release carries `checksums.txt` (the SHA-256 of every archive), `checksums.txt.sigstore.json` (its cosign keyless signature) and a build-provenance attestation of every archive, all made by the reusable workflow `Secruna/release-workflows/.github/workflows/build-sign.yml`, which the release workflow of this repository calls at a commit. | README.md | job:release / build-sign | job | S1 | active |
| CLM-install-matrix-time-limit | The install matrix (`.github/workflows/install-matrix.yml`) runs them on five platforms and fails a platform whose installation and scan take 300 seconds or more; it has not yet run on a hosted runner. | README.md | job:install-matrix / install (${{ matrix.platform }}) | job | S1 | active |
| CLM-scan-stated-limits | Scan is not a runtime control. It reads configuration at rest; it does not watch what an agent does, does not stop a tool call and does not contact an MCP server. A report without findings means that the rules of this version found nothing in the files they read. It says nothing about the rules the report lists as "not assessed" or about the sources listed in What Scan cannot see. | README.md; docs/release-notes/v0.1.0.md | doc:docs/scan/limits.md#limits-of-this-scan | doc | S1 | active |
| CLM-evidence-verify-offline | `secruna evidence verify` checks a pack without a network connection and without an account: the signature of the manifest, the SHA-256 and size of every file it lists, and the embedded checkpoint against the chain head. | docs/release-notes/evidence-v1.md | test:internal/cli#TestEvidenceVerifyIntact | test | E1 | withdrawn 2026-12-19 |
| CLM-evidence-verify-without-network | Without `--fetch-keyset`, `secruna evidence verify` checks a pack without a network connection and without an account: the signature of the manifest, the SHA-256 and size of every file it lists, and the embedded checkpoint against the chain head. | docs/release-notes/evidence-v1.md | test:internal/cli#TestEvidenceVerifyEgress | test | E1 | active |
| CLM-scan-precision-baseline | The precision table below is the pre-tuning baseline of the labelled run of 2026-12-01, not a post-tuning measurement; it is copied from the precision report. | docs/release-notes/v0.1.0.md | doc:docs/release-notes/v0.1.0-precision.md#scan-v010-precision--pre-tuning-baseline | doc | S1 | active |
| CLM-scan-performance-measured | On 2026-12-02 at commit `a8c201cd`, the median of five runs on an Apple M4 (native) and in Docker linux/arm64 with 8 CPU / 8 GB and with 4 CPU / 8 GB took 0.5 to 1.0 s for a 10,000-file repository and 2.09 to 2.20 s for `secruna scan --scope user`, which is above its limit of 2 s; the reference-machine figures follow when that measurement is recorded. | docs/release-notes/v0.1.0.md | doc:docs/release-notes/v0.1.0-performance.md#scan-v010-performance | doc | S1 | active |
| CLM-appsec-qualification | This recipe follows the vendor's documentation and has not been run against a tenant. | docs/ci/cortex-cloud.md; docs/ci/prisma-cloud.md | test:integrations/ci/test#TestAppSecSARIFRecipes | test | S1 | active |
| CLM-appsec-gap | Positionless findings currently prevent collector acceptance: the fresh corpus scan contains SCN-101 at `.claude/settings.json` without `region.startLine`. | docs/ci/cortex-cloud.md; docs/ci/prisma-cloud.md | test:integrations/ci/test#TestAppSecSARIF | test | S1 | active |
| CLM-appsec-evidence | The published example passes the tested required-field subset; this does not establish general compatibility or full SARIF schema validity. | docs/ci/cortex-cloud.md; docs/ci/prisma-cloud.md | test:integrations/ci/test#TestAppSecSARIF | test | S1 | active |
| CLM-appsec-cortex-cloud-prerequisites | Prerequisites from the [vendor documentation](https://cortex-docs.paloaltonetworks.com/application-security/application-security/onboard-data-sources/ingest-third-party-data-sources/generic-3rd-party-appsec-collector): Cortex Cloud with the Application Security licence add-on, an onboarded active repository and a Generic 3rd Party AppSec Collector providing an API URL, Token ID and API token. | docs/ci/cortex-cloud.md | doc:docs/ci/README.md#appsec-vendor-references | doc | S1 | active |
| CLM-appsec-cortex-cloud-mapping | The vendor documentation places accepted findings among SAST code weaknesses in the Code Weaknesses table. | docs/ci/cortex-cloud.md | doc:docs/ci/README.md#appsec-vendor-references | doc | S1 | active |
| CLM-appsec-cortex-cloud-endpoint | The snippets specify `POST <API URL>?repository_id=<id>&branch=<branch>` with `x-crtx-auth-id` and `Authorization` headers and the SARIF file as the JSON body. | docs/ci/cortex-cloud.md | test:integrations/ci/test#TestAppSecSARIFRecipes | test | S1 | active |
| CLM-appsec-upload-limit | Limit each upload to 10 MB and confirm the tenant's current upload limit before use. | docs/ci/cortex-cloud.md; docs/ci/prisma-cloud.md | doc:docs/ci/README.md#appsec-vendor-references | doc | S1 | active |
| CLM-appsec-vendor-scope | Documentary backing for vendor prerequisites, finding placement, upload limits and the Jenkins `catchError` step; tenant and hosted CI behaviour remains unverified. | docs/ci/README.md | doc:docs/ci/README.md#appsec-vendor-references | doc | S1 | active |
| CLM-appsec-limits | Use `--output sarif --sarif-split DIR` to write one file per repository, then upload each resulting file separately and check its size; splitting does not reduce a single-repository report, even when it exceeds 10 MB. | docs/ci/cortex-cloud.md; docs/ci/prisma-cloud.md | test:integrations/ci/test#TestAppSecSARIFSplit | test | S1 | active |
| CLM-appsec-user | User-scope findings are excluded from SARIF by default. | docs/ci/cortex-cloud.md; docs/ci/prisma-cloud.md | test:internal/scan/sarif#TestUserScopeRun | test | S1 | active |
| CLM-appsec-placement | Insert one of the following fragments after the existing `secruna scan --output sarif=secruna-reports/scan.sarif` step, retaining its scan failure policy and using an existing report in the same workspace. | docs/ci/cortex-cloud.md; docs/ci/prisma-cloud.md | test:integrations/ci/test#TestAppSecSARIFRecipes | test | S1 | active |
| CLM-appsec-runtime | Provide POSIX shell and curl 7.87.0 or later; the upload command uses HTTPS with TLS 1.2 or later and fails on transport errors and every non-2xx response, including redirects. | docs/ci/cortex-cloud.md; docs/ci/prisma-cloud.md | test:integrations/ci/test#TestAppSecSARIFRecipes | test | S1 | active |
| CLM-appsec-trust | Run the upload only in a trusted pipeline with a trusted HTTPS API URL; withhold credentials from untrusted pull requests and disable shell tracing. | docs/ci/cortex-cloud.md; docs/ci/prisma-cloud.md | test:integrations/ci/test#TestAppSecSARIFRecipes | test | S1 | active |
| CLM-appsec-cortex-cloud-credentials | Set `API_URL` and `REPOSITORY_ID` as trusted CI variables; bind `CORTEX_TOKEN_ID` and `CORTEX_TOKEN` from GitHub Actions secrets, masked and protected GitLab CI variables or Jenkins Secret Text credentials `cortex-token-id` and `cortex-token`. | docs/ci/cortex-cloud.md | test:integrations/ci/test#TestAppSecSARIFRecipes | test | S1 | active |
| CLM-appsec-cortex-cloud-branch | The Cortex snippets use the pull-request source branch when available and otherwise the CI branch name; use the standard branch or pull-request checkout in GitHub Actions, GitLab CI or Jenkins Multibranch Pipeline, and do not use these fragments for tag or custom-ref scans. | docs/ci/cortex-cloud.md | test:integrations/ci/test#TestAppSecSARIFRecipes | test | S1 | active |
| CLM-appsec-prisma-cloud-prerequisites | Prerequisites from the [vendor documentation](https://docs.prismacloud.io/content-collections/application-security/get-started/connect-code-and-build-providers/third-party-ingestion/sarif-ingestion): an onboarded repository, Application Security access under the applicable licence or add-on, Providers Create or Update permission and an API authentication token. | docs/ci/prisma-cloud.md | doc:docs/ci/README.md#appsec-vendor-references | doc | S1 | active |
| CLM-appsec-prisma-cloud-mapping | The vendor documentation places accepted findings among SAST code weaknesses under 3rd Party Weaknesses. | docs/ci/prisma-cloud.md | doc:docs/ci/README.md#appsec-vendor-references | doc | S1 | active |
| CLM-appsec-prisma-cloud-endpoint | The snippets specify `POST <API URL>/code/api/v2/uploads/uploadSarifFile` with `x-redlock-auth` authentication and multipart fields `file`, `repositoryId` and `fileName`. | docs/ci/prisma-cloud.md | test:integrations/ci/test#TestAppSecSARIFRecipes | test | S1 | active |
| CLM-appsec-prisma-cloud-credentials | Set `API_URL` to the tenant API base URL without a trailing slash and `REPOSITORY_ID` to the onboarded repository identifier; bind `PRISMA_TOKEN` from GitHub Actions secrets, a masked and protected GitLab CI variable or the Jenkins Secret Text credential `prisma-token`. | docs/ci/prisma-cloud.md | test:integrations/ci/test#TestAppSecSARIFRecipes | test | S1 | active |
| CLM-appsec-index | Cortex Cloud and Prisma Cloud upload recipes document the current source-position incompatibility and have not been run against a tenant. | docs/ci/README.md | test:integrations/ci/test#TestAppSecSARIFRecipes | test | S1 | active |
| CLM-appsec-offline | The fragments were tested offline with a stand-in for curl; they have not been run on GitHub Actions, GitLab CI or Jenkins, and the URL encoding, multipart format and TLS behaviour of curl were not tested. | docs/ci/cortex-cloud.md; docs/ci/prisma-cloud.md | test:integrations/ci/test#TestAppSecSARIFRecipes | test | S1 | active |
| CLM-appsec-directory | Create the report directory with `mkdir -p secruna-reports` before the scan; `secruna scan` does not create the directory of an output file. | docs/ci/cortex-cloud.md; docs/ci/prisma-cloud.md | test:integrations/ci/test#TestAppSecSARIFRecipes | test | S1 | active |
| CLM-appsec-status | A scan with findings at or above `--fail-on` exits 1, which by default ends the job before the upload: the GitHub Actions fragment therefore runs under `if: ${{ !cancelled() }}`, and in GitLab CI the scan entry of the same `script` must store the status in `scan_status` as shown below, with the fragment as the last entry, so that the job still ends with the scan's exit status. | docs/ci/cortex-cloud.md; docs/ci/prisma-cloud.md | test:integrations/ci/test#TestAppSecSARIFRecipes | test | S1 | active |
| CLM-appsec-jenkins | In Jenkins, wrap the scan step in `catchError(buildResult: 'FAILURE', stageResult: 'FAILURE')`, so that the upload stage runs and the build still fails. | docs/ci/cortex-cloud.md; docs/ci/prisma-cloud.md | doc:docs/ci/README.md#appsec-vendor-references | doc | S1 | active |
| CLM-appsec-cortex-cloud-split | To upload a file of a split report, run the fragment once per file and replace `secruna-reports/scan.sarif` with the path of that file. | docs/ci/cortex-cloud.md | test:integrations/ci/test#TestAppSecSARIFRecipes | test | S1 | active |
| CLM-appsec-prisma-cloud-split | To upload a file of a split report, run the fragment once per file, replace `secruna-reports/scan.sarif` with the path of that file and set `fileName` to its name. | docs/ci/prisma-cloud.md | test:integrations/ci/test#TestAppSecSARIFRecipes | test | S1 | active |
| CLM-scan-compare-exit | `--compare` alone does not change the exit code. | docs/scan/reports.md; docs/release-notes/scan-v0.2.md | test:internal/cli#TestScanExitCodes | test | S2 | active |
| CLM-report-merge-refusal | A result of another major schema version is refused with exit 2, and no merged file is written. | docs/scan/reports.md | test:internal/cli#TestScanExitCodes | test | S2 | active |
| CLM-report-pdf-no-typst | Without Typst on `PATH`, `secruna report --format pdf` exits 2 and writes no file. | docs/scan/reports.md; docs/release-notes/scan-v0.2.md | test:internal/cli#TestScanExitCodes | test | S2 | active |
| CLM-rules-test-exit | `secruna rules test` exits 0 when every case passes, 1 when a case fails or a rule has no case, and 2 when a rule is invalid. | docs/scan/custom-rules.md | test:internal/cli#TestRulesTestCommand | test | S2 | active |
| CLM-scan-custom-rule-invalid | A custom rule that names a detector, uses an `SCN-` id or repeats another rule's id makes `secruna scan` exit 2 with the diagnostic `rule_invalid` naming the file, and prints no report. | docs/scan/custom-rules.md | test:internal/cli#TestScanCustomRulesInvalid | test | S2 | active |
| CLM-feed-invalid-never-active | A local feed that is unsigned, signed by an unknown key or altered after signing is ignored with the diagnostic `feed_invalid`, and the embedded feed stays in use. | docs/scan/feed.md | test:internal/scan/feed#TestInvalidLocalFeedNeverBecomesActive | test | S2 | active |
| CLM-windows-scan-gate | A failure of the Scan rule-fixture, end-to-end or corpus tests in the Windows job fails the job that the release workflow needs. | docs/release-notes/scan-v0.2.md | test:tools/benchhook#TestWindowsReleaseGate | test | S2 | active |
| CLM-scan-org-bench-simulated | In the simulated benchmark `bench-org-300`, the organisation-mode library scanned 300 repositories in 4m30.75s of simulated time with 1005 requests, within the budget of 15 minutes. | docs/release-notes/scan-v0.2.md | doc:docs/release-notes/scan-v0.2-performance.md#scan-v02-performance-simulated-organisation-mode | doc | S2 | active |
| CLM-guard-hook-latency | On an Apple M4, one Guard hook process of `v0.1.9-rc.1` with a 200-rule policy took p50 111 to 171 ms, p95 139 to 287 ms and p99 174 to 2014 ms across the clients and events of the second of two runs; the p50 and p95 of the first run were higher. | CHANGELOG.md; docs/releases/guard-v0.1.md | doc:docs/releases/guard-v0.1.md#hook-latency | doc | G1 | active |
| CLM-guard-classifier-corpus | On the labelled command corpus, no command labelled `publish` or `outbound` is classified `read` or `local`, and at least 98 % of the commands outside the obfuscation set get their label. | docs/releases/guard-v0.1.md | test:pkg/classify#TestCorpus | test | G1 | active |
| CLM-guard-control-down-local | When Control is unreachable, the hook gives the same answer to a call that the policy decides locally as `auto` or `blocked`. | docs/releases/guard-v0.1.md | test:internal/guard/hook#TestControlDownKeepsLocalDecisions | test | G1 | active |
| CLM-guard-hook-best-effort | Hooks are not a security boundary on any client. | docs/releases/guard-v0.1.md | doc:docs/guard/limits.md#limits-of-the-hook-model | doc | G1 | active |
| CLM-guard-codex-fail-open | On Codex, a crashed, killed or timed-out hook lets the call run. | docs/releases/guard-v0.1.md | doc:docs/guard/limits.md#limits-of-the-hook-model | doc | G1 | active |
| CLM-guard-client-versions | No version of Claude Code, Cursor CLI or Codex has a passing run of the weekly compatibility job yet, and the job does not run the Cursor IDE. | docs/releases/guard-v0.1.md | doc:docs/compatibility.md#tested-versions | doc | G1 | active |
| CLM-guard-windows-tier | Guard on Windows is tier 2: the unit and conformance suites run on Windows, and their failures are listed in the release notes instead of blocking a release. | docs/releases/guard-v0.1.md | doc:docs/guard/limits.md#windows-tier-2 | doc | G1 | active |
| CLM-guard-remove-unregistered | In this source checkout, `secruna guard remove` is not registered as a command. | CHANGELOG.md; docs/releases/guard-v0.1.md | doc:docs/guard/quickstart.md#4-install | doc | G1 | active |
| CLM-guard-claude-failure | Claude Code 2.1.274 to 2.1.294 runs the call when the hook fails; enforce mode needs `--allow-fail-open`, while versions from 2.1.295 support the fail-closed option. | docs/releases/guard-v0.1.md | doc:docs/guard/capabilities.md#capabilities-per-client-version | doc | G1 | active |
| CLM-guard-apply-backup | At user scope, `guard apply` keeps a copy of each existing file it changes and records the backup path in its installation manifest. | docs/releases/guard-v0.1.md | doc:docs/guard/quickstart.md#4-install | doc | G1 | active |

## Reading the evidence

The no-execution row names `tools/repo-checks/claims#TestScanNoExecution`, which runs both
`tools/repo-checks/claims#TestExecutionImportBoundary` on the real `cmd/secruna` import graph and
`internal/cli#TestScanE2E` through the built binary. It also runs
`internal/cli#TestScanE2EExecutableSentinels` (hook, script and fake client) and its own MCP sentinel
negative control over the `multi-client` corpus fixture: deliberately executing the hook, script, fake client
or MCP command must create its sentinel in the fixture home, tripping the filesystem comparison used by the
read-only scan. All four tests are required in `testdata/required-tests.yaml`. The import check rejects
`os/exec` importers outside the explicit allowances; it is not a call-path proof for every command in an
allowed package. Optional client version detection is separate from executing scanned configuration: with
`--detect-versions`, Scan runs installed client binaries with `--version`, and the required tests
`internal/scan/versions#TestNeverExecutesFromScannedRoot` and `#TestNeverExecutesRelativePath` refuse a binary
resolved inside the scanned root or through a relative path. The owner reviews whether the row's sentence needs
that qualification in its own text.

The redaction row describes the corpus test's eight-character leak threshold, not detection of every possible
secret; the public prefix or suffix that a token format shares is not counted as secret characters. The test fails
when `docs/scan/README.md` names a channel for which it searched no output or an empty one, and when
`secruna mcp serve` offers a tool that it does not call. The sentence does not name the diagnostics on standard
error: the test searches them, but the scans of this corpus write none, so they are no evidence.
The determinism row is limited to the formats, fixed date and checkout comparison of `ci / determinism`.
The signed-release row names `release / build-sign`, which calls the reusable signing workflow at a commit.
`make claims` confirms only that this job exists; the required test
`tools/repo-checks/claims#TestJobBackingsHoldTheirSteps` asserts the call and reads the source of the signing
workflow in `tools/release-workflows`, not the copy at the called commit. In that source, the step "Verify the
signature, the checksums and the SBOMs against the built files" of the job `release` runs `cosign verify-blob`
against the identity of the signing workflow, `sha256sum --check --strict`, an SBOM presence check and
`gh attestation verify`, without tolerating a failure, before the step that creates the draft.
The install-matrix row describes an enforced time limit, not a published performance measurement; the same test
asserts that the job `install` lists five platforms and fails a cell at 300 seconds.

The Guard latency row reports a missed budget (NFR-3.1), not a met one. Its measurement is
`docs/claims-evidence/latency-2026-12-28.json`. `make claims` accepts a Markdown heading, not a JSON file, as a
document backing. The row currently points to the release notes that publish the claim: this is circular backing,
not independent evidence, and leaves NFR-0.14 unmet for this claim. A passing claims check does not resolve that gap.
The test `docs/releases#TestGuardNotesStateTheEvidence` compares the notes and the row with the JSON file and fails
when the file is absent, but it is not in `testdata/required-tests.yaml`. The claims check itself does not require
the JSON file. Closing this gap requires direct evidence-file backing in the check, or independent backing with
an enforced test that requires the evidence file.
The replay requirements NFR-3.4 and NFR-3.9 have no row: no replay result is recorded. Their release requirements
remain unmet; the absence of a result is not evidence of zero legitimate blocks or of meeting the Ask budget.

The Guard README and user-guide claims are not fully registered: adding rows also requires markers in those
texts. The release notes' measured memory and concurrency figures still have no independent backing accepted
by the claims check. Their source is `docs/claims-evidence/latency-2026-12-28.json`, which the check cannot use
directly as a document backing. These gaps leave NFR-0.14 unmet even when the marked claims pass the check.

## Release gate

A test backing counts only when the test is listed in `testdata/required-tests.yaml`, so that deleting or skipping
it fails CI, and when its file is part of the normal test run on Linux and the test itself never calls `t.Skip`. The
job `claims` of `.github/workflows/release.yml` runs `make claims` on the tagged commit, and the job `build-sign`,
which creates the draft, needs it: a release cannot be drafted while the check fails.

A job backing is checked for existence only: a workflow of that name has a job of that name. The check does not
confirm that the job is a required status check, because this repository does not hold the list of required checks.

## Claims of Scan v0.1 that have no row

None. The precision and performance rows are backed by generated documents, not by a CI job: the precision row by
the pre-tuning baseline report, the performance row by the measurement of 2026-12-02 on development machines. The
reference-machine measurement replaces the performance figures when it is recorded.

The registered `TestCommandCases` runs `TestControlRequestRecording` and the negative cases in
`tools/repo-checks/egress#TestControlDestinationBoundary`. They use a recording transport with no sockets;
they complement, but do not replace, Linux traces of the login/logout noninteractive caller refusal.
The CLI network/process import allowances are exact packages, with version-path reachability still checked;
`tools/repo-checks/claims#TestControlImportBoundary` rejects unrelated importers and subpackages.
