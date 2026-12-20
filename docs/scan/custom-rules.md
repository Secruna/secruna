# Custom rules

Status: pre-alpha. A custom rule is a YAML file in `.secruna/rules/` of the scanned repository, in the format of
the built-in rules (schema `secruna.rule/v1`, [rule-v1.schema.json](../schemas/rule-v1.schema.json)). The same
engine evaluates it. The docs test `docs/scan/examples_test.go` writes the files shown here into a fixture
repository and runs the commands, in the order of the page.

## Writing a rule

A custom rule matches a subject with a declarative condition; it cannot name a built-in detector. Its id must not
start with `SCN-`, and two rules must not share an id. This rule reports an MCP server whose name starts with
`internal-`:

<!-- docs-test: file .secruna/rules/ACME-001.yaml -->
```yaml
schema: secruna.rule/v1
id: ACME-001
version: 1
title: Internal MCP server configured
target: mcp
priority: should
release: custom
asi: [ASI04]
confidence: high
severity:
  default: medium
description:
  checks: "MCP servers whose name marks them as internal."
  rationale: "Internal servers belong in the managed configuration."
  false_positives: "A public server whose name starts with internal-."
remediation: "Remove the internal server from the repository configuration."
references:
  - { title: "MCP server configuration", url: "https://example.com/mcp", kind: vendor }
match:
  subject: { kind: mcp_server }
  where: { path: /name, matches: "^internal-" }
report:
  message: "MCP server {{server}} is internal."
  location: subject
  evidence:
    server: { from: "path:/name", upload: true }
tests:
  - { case: tp-1-internal, kind: true_positive, description: internal server }
  - { case: tn-1-public, kind: true_negative, description: public server }
```

## Testing a rule

Each case under `tests` has a directory `<id>.tests/<case>/` beside the rule, with the files of a repository under
`tree/` (a leading `dot-` stands for `.`) and the expected findings in `expected.json`:

<!-- docs-test: file .secruna/rules/ACME-001.tests/tp-1-internal/tree/dot-mcp.json -->
```json
{ "mcpServers": { "internal-billing": { "command": "node", "args": ["server.js"] } } }
```

<!-- docs-test: file .secruna/rules/ACME-001.tests/tp-1-internal/expected.json -->
```json
[{ "rule_id": "ACME-001", "evidence": { "server": "internal-billing" } }]
```

<!-- docs-test: file .secruna/rules/ACME-001.tests/tn-1-public/tree/dot-mcp.json -->
```json
{ "mcpServers": { "docs": { "command": "node", "args": ["docs.js"] } } }
```

<!-- docs-test: file .secruna/rules/ACME-001.tests/tn-1-public/expected.json -->
```json
[]
```

`secruna rules test [DIR]` (default `.secruna/rules`) runs the cases:

```console
$ secruna rules test
ok   ACME-001/tp-1-internal
ok   ACME-001/tn-1-public
```

<!-- claim: CLM-rules-test-exit -->
`secruna rules test` exits 0 when every case passes, 1 when a case fails or a rule has no case, and 2 when a rule
is invalid.

## Scanning with custom rules

`secruna scan` loads the custom rules of each repository it scans. Their findings carry `custom: true` in JSON
and count for `--fail-on` like any other finding:

<!-- docs-test: file .mcp.json -->
```json
{ "mcpServers": { "internal-billing": { "command": "node", "args": ["server.js"] } } }
```

<!-- docs-test: exit 1 -->
```console
$ secruna scan --rule ACME-001 --fail-on medium --output table .
MEDIUM    ACME-001  Internal MCP server configured
```

At most 200 rule files of 64 KiB each are read. `rules.custom: false` in `.secruna/scan.yaml`, or
`--ignore-repo-config`, turns custom rules off; `rules.custom_dir` names another directory of the repository.

<!-- claim: CLM-scan-custom-rule-invalid -->
A custom rule that names a detector, uses an `SCN-` id or repeats another rule's id makes `secruna scan` exit 2
with the diagnostic `rule_invalid` naming the file, and prints no report.

Limit: a custom rule comes from the scanned repository. Review a rule before you rely on a report without its
findings, as you would review any other file of that repository.

[Scan user guide](README.md) · [Rule pages](rules/README.md)
