# `testdata` — Shared test data

Language-neutral conformance vectors, golden fixtures and corpora shared by the packages of this module and by the private platform repository.

| | |
|---|---|
| Licence | Apache-2.0 |
| First release | Scan v0.1 (S1) |
| Design | Design notes (private): tech-stack §6, guard-classification §9 |
| Status | **Empty.** The repository bootstrap created this directory with no content |

Rules for everything below this directory: synthetic names only (`acme`, `Alice`, `Bob`, `example.com`, `.test`); secret-shaped values are written with the `{{secret:<pattern>:<n>}}` template or assembled from parts at run time, never stored literally; no recorded real tool-call history.
