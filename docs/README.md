# Documentation

## What is here

| Path | Content |
|---|---|
| [`scan/`](scan/README.md) | Scan user guide, [what Scan cannot see](scan/limits.md), [pre-commit use](scan/pre-commit.md) and one page per rule ([`scan/rules/`](scan/rules/README.md), generated from `rules/`) |
| [`ci/`](ci/README.md) | Running Scan in CI systems other than GitHub Actions |
| [`public/`](public/guard-limits.md) | Guard's stated limits |
| [`schemas/`](schemas) | The JSON Schemas of every published format, with their generator |
| [`examples/`](examples) | Worked examples and reference scripts for the formats: scan results, policies, bundles, classification, events, deployment values |
| [`release-notes/`](release-notes) | Release notes |
| [`claims.md`](claims.md) | Every user-facing statement and the test that backs it |
| [`compatibility.md`](compatibility.md) | Client versions per Guard release (generated) |

## Design documents

The architecture, decision, security and product documents are not in this repository. Since the split of the
repository (ADR 0030) they are design notes kept in the private platform repository, together with Control and
Evidence. READMEs and code comments in this repository cite them by name and section, for example
"design notes (private): scan-engine §5.5"; requirement and decision ids (`SEC-7`, `NFR-1.2`, `ADR 0010`) are
kept as ids. A statement that a user relies on belongs in a document of this repository and in
[`claims.md`](claims.md), not only in the design notes.
