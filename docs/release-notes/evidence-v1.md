# Secruna Evidence v1 release notes

Evidence v1 has not been released yet. These notes record the state of its framework mappings and of the checks
that a release needs; they are updated before the release.

## What Evidence v1 does

Evidence is a module of Secruna Control and is included in the Control plan. It computes an evidence pack for one
framework mapping and one period from the Control audit log: a PDF, an XLSX workbook and a signed manifest. Each
control of the mapping gets one of six statuses (Evidenced, Partially evidenced, Gap, Not assessed, Attested,
Not applicable). A pack is not an audit opinion and not a certification.

The open-source `secruna` binary verifies a pack:

```sh
secruna evidence verify PACK_DIR --keyset keyset.json
```

Without `--fetch-keyset`, `secruna evidence verify` checks a pack without a network connection and without an account: the signature of the manifest, the SHA-256 and size of every file it lists, and the embedded checkpoint against the chain head. <!-- claim: CLM-evidence-verify-without-network -->
It exits 0 only when the signer is verified with a key set you supplied (`--keyset`) or fetched
(`--fetch-keyset`), or with `--trust-embedded-keys`, which the output states; `secruna evidence verify --help`
lists every exit code.

## Review state of each mapping

A mapping is released only after a named person with domain knowledge, who is not its author, has reviewed it.
No mapping has been reviewed yet. A pack for a draft mapping says "Mapping review: not reviewed".

| Mapping | Key | Version | Controls | Review state | Reviewer | Identifiers |
|---|---|---|---|---|---|---|
| NCSC guidance on agentic AI | `ncsc-agentic-ai` | 2026.1 | 7 | draft, not reviewed | none | Secruna's labels; the guidance has no numbered controls |
| ISO/IEC 42001:2023 Annex A | `iso-42001-annex-a` | 2026.1 | 6 | draft, not reviewed | none | Not yet checked against the standard |
| CSA AI-CAIQ | `csa-ai-caiq` | 2026.1 | 9 | draft, not reviewed | none | Secruna's labels until the question identifiers are filled in |

The licence note of each mapping is a draft as well.

## Excel manual check

The workbook is meant to open in Microsoft Excel and in LibreOffice without a warning or a repair prompt. The manual
check in Microsoft Excel has not been performed: its result is **not assessed**. Automated tests of the workbook
package do not replace opening it in Excel.

## Before release

1. A reviewer is named and records the review of each mapping; the table above shows reviewer and review date.
2. The workbook of a generated pack is opened in Microsoft Excel and the result is recorded here.
3. The PDF of each mapping is rendered and its pages are read by the acceptance run.
