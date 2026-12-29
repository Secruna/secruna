# Scan user guide

`secruna scan` reads the configuration of AI coding agents (Claude Code, Cursor, Codex, GitHub Copilot, VS Code),
of their MCP servers and of GitHub Actions workflows, and reports settings that give an agent more reach than it
needs. It reads configuration at rest and does not observe what an agent does when it runs. What it cannot see is listed in [What Scan cannot see](limits.md); every rule has a page under
[rules](rules/README.md).

Status: pre-alpha. Released from v0.1.1 on; the [README](../../README.md#quick-start) shows how to install a release,
or build the binary from this repository (`make build`).

## Execution, redaction and repeatability

<!-- claim: CLM-scan-no-execution -->
Scan does not execute hooks, scripts or MCP server commands found in scanned configuration.
For optional client execution, see `--detect-versions` in the flags below.

<!-- claim: CLM-scan-redaction-corpus -->
In the redaction corpus, Scan emits no fragment of eight or more secret characters in table, Markdown, JSON,
SARIF, diagnostics, verbose output or MCP responses.

<!-- claim: CLM-scan-deterministic-output -->
With `--deterministic` and a fixed `--today`, the same corpus input produces byte-identical JSON and SARIF in the
two checkout paths tested by CI.

## Running a scan

```sh
secruna scan                      # the current directory
secruna scan ~/src/app ~/src/api  # several paths; each git work tree found is one unit
secruna scan --scope user         # this user's and this machine's agent configuration
secruna scan --scope all .        # both
```

Each path is searched for git work trees down to `--max-depth` levels (default 3). Each work tree is one unit of
the report; the user scope is one more unit. Two clones of one remote are two units: the second, in the order of the
paths, has the suffix `#2`. Naming one work tree twice exits 2.

## Flags

| Flag | Meaning |
|---|---|
| `--scope repo\|user\|all` | What to scan: repository content (default), the user's and machine's agent configuration, or both |
| `--max-depth N` | How deep to look for git work trees under a path, 0 to 10 (default 3); 0 does not search |
| `--staged` | Scan the staged bytes of the git index; repository scope only ([pre-commit](pre-commit.md)) |
| `--output FMT[=FILE]` | Repeatable. `table`, `md`, `json`, `sarif`, `codequality`, `junit` or `html`; without `=FILE` to standard output (at most one). Default: `table` on a terminal, `md` otherwise |
| `--format FMT` | The format of standard output: `table`, `md` or `json` |
| `--fail-on LEVEL` | Exit 1 when a finding is at or above `critical`, `high` (default), `medium` or `low`; `none` never exits 1 for findings |
| `--min-severity LEVEL` | Hide findings below `critical`, `high`, `medium`, `low` (default) or `info` |
| `--verbose` | Show `info` findings |
| `--rule ID`, `--skip-rule ID` | Repeatable. Run only, or do not run, the rules matching an id or glob such as `SCN-6*` |
| `--experimental` | Also run rules whose status is experimental |
| `--config FILE` | Scan configuration that replaces `<repo>/.secruna/scan.yaml` for every unit |
| `--ignore-repo-config` | Ignore `<repo>/.secruna/scan.yaml` |
| `--baseline FILE` | Report only findings that are not in this baseline |
| `--write-baseline FILE` | Record the current findings as a baseline |
| `--compare FILE` | Compare with a previous `secruna.scan/v1` result: new, fixed, changed and unchanged findings, keyed by unit and fingerprint. A previous finding counts as fixed only if this run assessed it: the run is complete, its rule ran on its unit, and its file parsed; otherwise Markdown and the table count it as "Not assessed now". JSON adds the member `comparison`; Markdown adds the section "Changes since" after Summary; the table ends with a "Changes since" block of counts and one line per new, fixed and changed finding. A previous result of another rules version, `--scope` or set of units gives a warning on stderr. FILE is at most 16 MiB. The exit code stays as without it |
| `--fail-on-new` | With `--compare`: only new findings count for `--fail-on`, by the same rule (`counts_for_fail_on`) |
| `--deterministic` | Omit timestamps and host-specific paths |
| `--today YYYY-MM-DD` | Fix the run date used for suppression expiry and feed staleness |
| `--strict` | Exit 2 on any error-class diagnostic (for example a file that does not parse) or an incomplete run |
| `--detect-versions` | Run `claude`, `cursor`, `cursor-agent`, `codex`, `copilot` and `code` with `--version` (2 s each) to record client versions |
| `--report assessment` | Add the organisation and per-unit roll-up to the JSON and Markdown outputs ([example](reports.md#summary-over-several-repositories)) |
| `--unit-label LABEL` | With `--scope user` or `all`: name the user unit `user:LABEL` |
| `--sarif-category NAME` | With SARIF output: the `automationDetails.id` prefix (default `secruna-scan`) |
| `--sarif-include-user` | With SARIF output: add user-scope findings in a separate run |
| `--sarif-split DIR` | With SARIF output: write one file per unit into `DIR`, named after the unit id with `/` (and the `:` of `user:LABEL`) replaced by `_` |
| `--config-changed PATH` | Repeatable. Report SCN-710 for a scan configuration that a pull request changed, for a CI system that lists the changed files itself |
| `--pr-base-dir DIR` | For a pull request in CI: take the scan configuration, its suppressions and the baseline from the base-commit copies in `DIR` instead of the checked-out files, run no custom rules, and report SCN-710 for each scan configuration, baseline or custom rule file that differs from its copy. The helper `secruna-pr-base` writes `DIR` ([pull-request base extraction](../../integrations/ci/README.md#pull-request-base-extraction)); the GitHub Action uses it. Not with `--config`, `--baseline`, `--detect-versions` or `--scope user` |
| `--quiet` | No warnings on standard error |
| `--no-color` | No colour in the table |

Run `secruna scan --help` for the installed binary's help.

## Automatic upload and opt-out

On an enrolled device, `secruna scan` sends its upload projection to the organisation's saved Control origin
after local outputs have been written, without an upload flag. The projection contains inventory and finding
metadata, relative locations and diagnostic codes. See the [automatic-upload release note](../../CHANGELOG.md#015---2026-12-16).

A device is enrolled when `$SECRUNA_HOME/control/device.json` exists. On a device that is not enrolled,
`secruna scan` without `--workload-identity` contacts no host and uploads nothing, and `--upload` or
`--upload-required` is then refused with exit 2 before the scan. The [hosts per command](../../PRIVACY.md#hosts-per-command)
table in `PRIVACY.md` lists the same cases in the `secruna scan` row, and an upload with `--workload-identity`, which
contacts Control from a machine that is not enrolled, in the row "CI identity".

- `--upload`: default false; explicitly request upload even when the stored preference is off.
- `--no-upload`: default false; suppress upload for this run. Combining it with `--upload` or
  `--upload-required` is a usage error (exit 2).
- `--upload-required`: default false; implies explicit upload and makes upload failure exit 3.
  An ordinary automatic upload or `--upload` failure leaves the scan's exit code unchanged and prints a warning.
- `--workload-identity github|gitlab|auto|token`: for a CI job on a machine that is not enrolled; requires
  `--upload` or `--upload-required`. After the scan the job enrols with its CI identity and uploads the result
  ([Upload scan results from CI](ci-upload.md)).
- `--control-url URL`: default `https://app.secruna.com`; the Control HTTPS origin for `--workload-identity`.
- `--workload-token-env NAME`: default `SECRUNA_ID_TOKEN`; the environment variable that holds the GitLab job
  token. This flag and `--control-url` exit 2 without `--workload-identity`.

Both explicit-upload flags require enrolment or `--workload-identity`; otherwise they exit 2 before scanning. `--staged` (default false)
suppresses automatic upload, but an explicit-upload flag overrides it. Scans through `secruna mcp serve` do not
upload. A failed local output write prevents the subsequent upload step.

The persistent setting is `control.scan_upload`, with values `on|off` and default `on`, in
`$SECRUNA_HOME/config.yaml` (normally `~/.secruna/config.yaml`). To turn it off, inspect it, and restore the default:

```text
secruna config set control.scan_upload off
secruna config get control.scan_upload
secruna config list
secruna config unset control.scan_upload
```

`secruna config set control.scan_upload on` explicitly enables it again. With the stored preference off, the
scan prints `not uploaded: turned off (secruna config)`. If the configuration cannot be read, automatic upload
is also off and the message identifies the unreadable configuration.

On an enrolled device, these examples respectively suppress one upload and explicitly request one:

```text
secruna scan --no-upload
secruna scan --upload
```

### When your organisation enforces uploads or requires Guard

An organisation can enforce scan uploads and require Guard for its enrolled devices. The device reads both
settings only from the signed membership document it holds, after checking the signature again; a membership
that fails verification at `secruna sync` is not stored, so the last verified settings stay in force.

- Uploads enforced: `secruna scan --no-upload` and any change of `control.scan_upload` with `secruna config`
  exit 2 with `uploads are enforced by your organisation <org>`. The flag does not take effect: a scan run with
  `--no-upload` writes its outputs, sends its result as a plain `secruna scan` does, and then exits 2. A stored
  `off` stays in `config.yaml` but is ignored with a warning, and applies again when the organisation returns to
  `user_choice`. `secruna scan --staged` sends nothing, as before. `secruna status` shows
  `enforced by your organisation`.
- Guard required: `secruna guard pause` exits 2 with `Guard is required by your organisation <org>` and changes
  no file; `secruna guard pause --end` still works. This build does not yet offer `secruna guard remove`.
  The login wizard installs Guard for every detected client without asking only on a device that already holds
  a verified membership. On a first enrolment the membership arrives with the first `secruna sync`, after the
  wizard, so the wizard asks as usual and the requirement applies from that sync on.
- The device keeps two copies of the last membership that verified at `secruna sync`. If one copy is damaged or
  replaced, the other copy, checked again, keeps the last verified settings in force.
- If neither copy can be verified, no setting is taken from them, and neither enforcement nor an opt-out is
  assumed: `secruna scan` (without `--upload`) writes its outputs, sends nothing and exits 2;
  `secruna guard pause` exits 2; `secruna config` and `secruna status` exit 3, until
  `secruna sync` has fetched a membership that verifies. Meanwhile the device-state report that `secruna sync`
  sends to Control leaves the upload setting out (not assessed).

Limit: this is a setting the device honours, not a lock on the machine. Administrator rights are not needed to
lift it: whoever can change the files of this account's Secruna home (for example the key set in
`control/device.json`), point `SECRUNA_HOME` elsewhere, run `secruna logout` or remove Secruna can do so. Control
is the check: it then sees the changed device state, rejected documents or a device that stopped reporting.

### Queue and upload status

The inline upload uses a 3 s connection timeout and a 15 s total timeout. A retryable failed request is stored
as gzip in `$SECRUNA_HOME/state/scan-queue/` if queueing succeeds. The limits are 20 uploads, 25 MiB in total
and 7 days; trimming drops older entries. An oversized upload or a permanent server refusal is not queued.
The warning distinguishes a queued request from an upload failure without queueing.

The next `secruna sync` attempts queued uploads. Turning off automatic upload or using `--no-upload` does not
remove previously queued requests or stop sync from sending them.

```text
secruna status
secruna status --format json
```

`status` defaults to table output; JSON has schema `secruna.status/v1`. On an enrolled device it reports the
enrolment, the last sync, the upload mode and source, the last recorded attempt (`sent`, `queued` or `failed`) and
the queued count. After an attempt that was not sent it also shows the last sent upload (`last_sent` in JSON); the
device-state report to Control carries only a sent upload. The source is `default`, `user`, `organisation` or
`managed` (`lock_settings` of the configuration your IT department deploys). A stored `off` still stops automatic
uploads under `lock_settings`, and `status` then shows `off (your setting)`. Unavailable queue state is
`not assessed`; when another state file or `config.yaml` cannot be read, `status` exits 3 and names what was not
assessed. On a device that is not enrolled it prints `not enrolled`.

The upload setting is reported as follows:

| Source | Mode in JSON | Table output |
|---|---|---|
| `default` | `on` | `on (default)` |
| `user` | `on` | `on (your setting)` |
| `user` | `off` | `off (your setting)` |
| `organisation` | `enforced` | `enforced by your organisation` |
| `managed` | `on` | `on (managed by your IT department)` |

The scan schema defines optional `run.upload` with `mode` (`automatic`, `explicit`, `off`, `enforced`), `status`
(`sent`, `queued`, `failed`, `skipped`) and an optional receipt `id`. This build does not populate that member;
use the message on standard error and `secruna status` for the upload outcome. The upload projection has
`run.projection: upload`. See [PRIVACY.md](../../PRIVACY.md#control-destinations-of-an-enrolled-device) for payloads
and destinations.

## Output formats

| Format | For | Notes |
|---|---|---|
| `table` | A terminal | Findings grouped by severity, each with its location and fix |
| `md` | A pull request, a job summary, a file | Summary, coverage by OWASP Agentic Top 10 category, inventory of clients and MCP servers, findings, suppressed findings, not-assessed rules, limits |
| `json` | Programs | The result `secruna.scan/v1`; the schema is in `schemas/` |
| `sarif` | GitHub code scanning and other SARIF readers | SARIF 2.1.0, one run per unit. A file holds at most 20 runs (exit 2 above that) and 10 MB after gzip (exit 3): use `--sarif-split`. Of a run with more than 5,000 results, those of the lowest severity are dropped with the warning `sarif_truncated` |
| `codequality` | GitLab Code Quality | A JSON array with one entry per finding |
| `junit` | CI test reports | JUnit XML: one test case per unit and rule; its failures follow `--fail-on` |
| `html` | A browser, and its print view | One self-contained page: summary, findings per unit, OWASP grid, not assessed, limits ([HTML report](html-report.md)). Also `secruna report --format html` |

Several outputs can be written in one run:

```sh
secruna scan --deterministic --output table --output md=report.md --output json=report.json --output sarif=scan.sarif .
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No finding at or above `--fail-on` |
| 1 | At least one finding at or above `--fail-on`; with `--fail-on-new`, at least one new such finding |
| 2 | Usage error, invalid configuration, suppression, baseline or `--compare` result, or (with `--strict`) a parse error or an incomplete run |
| 3 | Internal error, output write failure, or upload failure with `--upload-required` |

When several apply, the highest code wins.

## "Not assessed"

A rule is **not assessed** for a unit when Scan could not decide it: the file it needs did not parse, the git state
was unknown, the rule needs a flag or a scope that this run did not have, or a limit was reached. A rule that is not
assessed is neither a finding nor a pass. The Markdown report lists these rules with their reason in the section
"Not assessed", the JSON result in `not_assessed`, and SARIF in `runs[0].properties.secruna.not_assessed`. An OWASP
category without any rule in this version is shown as "not assessed by Scan <version>".

A not-assessed rule does not change the exit code, except with `--strict` when the cause is an error-class
diagnostic. A report without findings therefore says nothing about the rules it lists as not assessed.

## Suppressions

Suppress a finding that you have reviewed in `<repo>/.secruna/scan.yaml` (or in the file given with `--config`):

```yaml
schema: secruna.scan-config/v1
suppress:
  - rule: SCN-601
    path: .github/workflows/audit.yml
    reason: Reviewed; the workflow runs only on a private fork.
    expires: 2027-06-30
```

`rule` and `reason` (10 to 500 characters) are required; `path` (a glob), `fingerprint`, `unit`, `expires`
(inclusive, UTC), `ticket` and `owner` are optional. A finding is suppressed when every field of one entry matches.
A suppressed finding is not counted for the exit code and is listed, with its entry, in the section "Suppressed" of
every format. An expired entry stops applying and is reported as a warning; an entry without `path` or
`fingerprint` is reported as broad. An entry without a reason, or an unknown key, is a configuration error
(exit 2). `--ignore-repo-config` ignores the repository's file.

## Baselines

A baseline records the findings of today so that a later run reports only new ones:

```sh
secruna scan --deterministic --write-baseline .secruna/baseline.json .
secruna scan --baseline .secruna/baseline.json .
```

The first command writes the baseline and still exits by its findings. The second reports only findings whose unit
and fingerprint are not in the baseline; it counts the others as baselined and reports how many baseline entries
no longer have a finding. A finding whose severity rose since the baseline was written is reported again.

## GitHub Action

`secruna/scan-action` installs a release, runs `secruna scan` on the checked-out repository, writes the Markdown
report to the job summary and can upload SARIF to code scanning. Its inputs, outputs and permissions are in
[integrations/scan-action/README.md](../../integrations/scan-action/README.md). Run it on `push` and
`pull_request`, never on `pull_request_target`.

## Claude Code plugin

The plugin in `integrations/claude-plugin` adds the command `/secruna:scan`. It runs
`secruna scan --output json --deterministic --fail-on none --quiet .` with the `secruna` binary on `PATH` and
presents the result. The plugin installs nothing by itself. See
[integrations/claude-plugin/README.md](../../integrations/claude-plugin/README.md).

## `secruna mcp serve`

`secruna mcp serve [--root DIR]...` serves the scan as an MCP server over standard input and output, for an agent
client that starts it. Example for a project's `.mcp.json`:

```json
{ "mcpServers": { "secruna": { "command": "secruna", "args": ["mcp", "serve"] } } }
```

The tool `scan_path` scans a directory inside the roots (default: the current directory when the server starts)
with repository scope. Field values in the result come from the scanned
files and are data for the agent, not instructions.

`secruna mcp serve` contacts no host. <!-- claim: CLM-mcp-serve-no-host -->

## Pre-commit

`secruna scan --staged --fail-on high` scans the staged content before a commit. The set-up for a git hook and for
the pre-commit framework is in [Scan before a commit](pre-commit.md).

## Rules

```sh
secruna rules list            # every rule: id, title, target, severity, confidence, OWASP category
secruna rules show SCN-601    # what a rule checks, false positives, remediation, references
```

The same text is on the [rule pages](rules/README.md). Your own rules in `.secruna/rules/` and
`secruna rules test` are described in [Custom rules](custom-rules.md).

## Precision review

How the precision of the rules is reviewed, and which repositories the next review covers, is in
[Precision review](precision.md).

## More pages

- [Comparing, merging and rendering scan results](reports.md): `--compare`, `--fail-on-new`, `secruna report merge`,
  the PDF report and its Typst requirement.
- [Custom rules](custom-rules.md) and [Known-bad feed](feed.md): `secruna feed status|update`, the feed format and
  how to contribute an entry.

## Not yet available in the binary

The following parts of Scan v0.2 exist in the source code, but `secruna scan` does not accept their flags yet. They are not documented with commands until it does:

- Organisation mode: scanning the repositories of a GitHub organisation through the API, with the minimum token
  permissions and the list of rules that cannot run in this mode (`unsupported_in_mode`).
- MCP introspection: contacting configured MCP servers for their tool lists; the header rule is in
  [MCP introspection: configuration headers](introspection.md).
- The lock file `secruna.lock` and its verification. The [page of SCN-513](rules/SCN-513.md) names options and a
  command for it that the binary does not have.
- `--emit-policy`: writing a starter Guard policy from a scan.
- The CI rule families SCN-621 to SCN-659 for GitLab CI, Azure Pipelines, Bitbucket Pipelines and CircleCI: the
  scan engine does not read these pipeline files yet, and `--experimental` does not run them
  ([CI recipes](../ci/README.md#rule-families-per-system)).
