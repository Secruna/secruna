# Comparing, merging and rendering scan results

Status: pre-alpha. This page describes `secruna scan` with `--compare`, `--fail-on-new` and `--report assessment`,
`secruna report merge` and `secruna report --format md|pdf`. The docs test `docs/scan/examples_test.go` runs each
command of the console examples here on a fixture repository, in the order of the page, and checks the exit code
and the output lines shown.

## Comparing with a previous result

Save a result in JSON. Here the repository has one MCP server that is not pinned to a version:

<!-- docs-test: file .mcp.json -->
```json
{ "mcpServers": { "docs": { "command": "npx", "args": ["-y", "@acme/docs-mcp"] } } }
```

```console
$ secruna scan --deterministic --fail-on none --output json=before.json --output table .
HIGH      SCN-502  MCP server not pinned to a version
Exit 0 (--fail-on none)
```

With `--fail-on-new`, only new findings count for `--fail-on`. Compared with itself, the run has no new finding
and exits 0, although SCN-502 is high:

```console
$ secruna scan --deterministic --compare before.json --fail-on-new --output table .
Changes   since before.json: 0 new · 0 fixed · 0 severity changed · 1 unchanged
```

A later change allows the agent every shell command:

<!-- docs-test: file .claude/settings.json -->
```json
{ "permissions": { "allow": ["Bash(*)"] } }
```

`--compare FILE` compares this run with the saved result. Findings are matched by unit and fingerprint; each is
new, fixed, changed (its severity changed) or unchanged. The table ends with a "Changes" block, the Markdown
report has the section "Changes since" after the summary, and JSON has the member `comparison`.

<!-- docs-test: exit 1 -->
```console
$ secruna scan --deterministic --compare before.json --fail-on-new --output table .
Changes   since before.json: 1 new · 0 fixed · 0 severity changed · 1 unchanged
New       HIGH  SCN-105  example.com/acme/app  .claude/settings.json
```

<!-- claim: CLM-scan-compare-exit -->
`--compare` alone does not change the exit code. Here the new SCN-105 finding makes the run exit 1.

A previous finding counts as fixed only if this run assessed it: the run is complete, the rule ran on the unit and
the file parsed. Otherwise the comparison counts it as not assessed now, never as fixed.

## Summary over several repositories

`--report assessment` adds a roll-up over all scanned units. Give the directory that holds the repositories, for
example `~/src`, or name several paths ([how paths are searched](README.md#running-a-scan)). In the fixture
repository of this page the roll-up has one unit:

```console
$ secruna scan --deterministic --fail-on none --report assessment --output md .
## Organisation summary
1 unit was assessed.
| SCN-502 | 1 | 1 |
## Per-repository table
| example.com/acme/app | 0 | 2 | 0 | 0 | 0 | Claude Code | 1 | 0 |
```

The Markdown report gets two sections before "Findings"; JSON gets the member `assessment` with the same data:

- **Organisation summary** (`organisation`): the number of units, the findings by severity, the five rules with the
  most findings, the agent clients by number of units, and the MCP servers by number of units. A server that
  several repositories start in the same way is one entry, under its most common name.
- **Per-repository table** (`per_unit`): one row per unit with its findings by severity, agent clients, number of
  MCP servers and number of workflows with agents. The unit with the most critical findings is first, then by
  high, medium and low findings and by unit id.

Only reported findings are counted; suppressed and baselined findings, and findings hidden by `--min-severity`,
are not. A row without findings does not mean that every rule ran: see "Not assessed" in the same report. The
other output formats do not show the roll-up.

## Merging results

`secruna report merge` merges several results into one result with a per-unit roll-up, for example the
`--scope user` results of several machines. Name each machine's user unit with `--unit-label`:

```console
$ secruna scan --scope user --unit-label alice --deterministic --fail-on none --output json=alice.json
$ secruna scan --scope user --unit-label bob --deterministic --fail-on none --output json=bob.json
$ secruna report merge alice.json bob.json -o merged.json
$ secruna report --format md merged.json -o merged.md
```

<!-- claim: CLM-report-merge-refusal -->
A result of another major schema version is refused with exit 2, and no merged file is written.
The command's help also names duplicate unit ids and results of another mode or `--fail-on` as refused.

The members `comparison` (`--compare`) and `lock` describe one run and are not merged. When an input has one, the
merged `run.flags` names it, for example `merged_dropped_members=comparison`; the Markdown report does not show it.

`secruna report --format md` renders a saved result as Markdown; `--format html` is described in
[HTML report](html-report.md).

## PDF assessment report

`secruna report --format pdf SCAN.json` renders an assessment report (cover, inventory, findings, remediation
plan and a starter policy) with [Typst](https://github.com/typst/typst/releases) 0.14 or 0.15, which must be on
`PATH`. Secruna does not install Typst. `--title`, `--client-name` and `--assessor` set the cover; `--policy FILE`
shows a policy file instead of the generated starter policy; `-o` names the output (default `report.pdf`).

<!-- claim: CLM-report-pdf-no-typst -->
Without Typst on `PATH`, `secruna report --format pdf` exits 2 and writes no file.

<!-- docs-test: exit 2 -->
```console
$ secruna report --format pdf merged.json -o assessment.pdf
Typst is not available: typst was not found on PATH. Install Typst
```

Limit: the PDF output is a prototype. The tests that compile the template with a real Typst have not yet run in
CI, so the layout and the content of the PDF file are not verified.

[Scan user guide](README.md) · [What Scan cannot see](limits.md)
