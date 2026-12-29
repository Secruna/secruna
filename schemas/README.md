# `schemas` — Published JSON Schemas

Published JSON Schemas (generated or hand-written), embedded by `pkg/schema`.

| | |
|---|---|
| Licence | Apache-2.0 |
| First release | Scan v0.1 (S1) |
| Design | Design notes (private): conventions §6, tech-stack §5 |
| Status | **First versions.** Scan: `scan-v1`, `rule-v1`, `scan-config-v1`, `baseline-v1`, `feed-v1`, `lock-v1`. Guard: `policy-v1`, `decision-v1`, `action-v1`, `event-v1`, `keyset-v1`; classification table: `classify-table-v1`; compile report: `compile-report-v1`; `secruna guard status --json`: `guard-status-v1`. All are byte-for-byte copies of `docs/schemas/` |

The first versions are the design copies under `docs/schemas/`. They are copied here, and into `pkg/schema/schemas/` for embedding, by `go run ./tools/gen/schemacopy`. Do not edit them here: edit the design copy and run the generator. `TestEmbeddedSchemasAreThePublishedCopies` checks all three copies byte for byte.
