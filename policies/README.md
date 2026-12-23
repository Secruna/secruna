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
The tests also refuse a second line for a recorded `(id, version)` and a version skipped between 1 and the
manifest's. They cannot detect a recorded line rewritten in place; a review of `testdata/catalogue.sum` must.

Limits of `protected-branches` version 1:

- Its rule asks the developer (`then: ask`, route self). The rule's description names the approvers of the team;
  that holds only after an organisation sets an approver group in the rule's decision.
- It matches a push that names `main` or `release/*`, alone or as the target of a refspec (`HEAD:main`). It does not
  match `+main`, `refs/heads/main`, `--all`, `--mirror` or a push without a branch name. Those fall to the default
  for publishing, which is Ask unless the foundation or the organisation changes it.

Licence: Apache-2.0 (ADR 0010, point 4).
