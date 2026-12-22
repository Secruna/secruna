# `policies` — Policy templates and the policy catalogue

The policy catalogue: the templates `baseline`, `strict` and `unattended`, which `internal/cli` embeds for
`secruna guard init --template`, the add-on `protected-branches`, and the manifest `catalogue/catalogue.yaml` that lists the
four with a name, a description, a kind (`foundation` or `add-on`) and a version.

| | |
|---|---|
| Licence | Apache-2.0 |
| First release | Guard v0.1 (G1) |
| Design | Design notes (private): policy-language Part A (documents) and Part D (catalogue manifest) |
| Status | Templates, add-on and manifest in place; every rule carries a `title` and a `description` |

Changing a policy file: raise its `version` in `catalogue/catalogue.yaml`, then record the new hash with
`tools/go test ./policies -run TestCatalogueVersions -update`. `testdata/catalogue.sum` keeps one line per shipped
`(id, version)`; a recorded line is never changed, so a file that changes without a version bump fails the test.

Licence: Apache-2.0 (ADR 0010, point 4).
