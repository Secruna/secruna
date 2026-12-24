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

Changing a policy file, comments included (the version check hashes the bytes of the file, so one version always means
one text):

1. Raise its `version` in `catalogue/catalogue.yaml` and in the list that `TestCatalogueManifest` expects.
2. Record the new hash, and rewrite the `.names` goldens, which hold the version and every title and description:
   `tools/go test ./policies -run 'TestCatalogueVersions|TestCatalogueRuleNames' -update`.
3. For a template, a change other than a rule's title or description also needs
   `tools/go test ./pkg/policy -run TestNamesKeepCompiledBytes -update-names`.
4. Review the diff of the golden files. In `testdata/catalogue.sum` only a new line may appear.

`testdata/catalogue.sum` keeps one line per shipped `(id, version)`; a recorded line is never changed, so a file that
changes without a version bump fails the test. The tests also refuse a second line for a recorded `(id, version)` and
a version skipped between 1 and the manifest's. They cannot detect a recorded line rewritten in place; a review of
`testdata/catalogue.sum` must.

The `.decisions` goldens change only with a decision or with the list `conformanceActions` in `catalogue_test.go`.
After adding an action, run `tools/go test ./policies -run TestCatalogueDecisionsUnchanged -update` and check that the
diff only adds lines: a changed line is a changed decision.

Limits of `protected-branches` version 1:

- Its rule asks the developer (`then: ask`, route self). The rule's description names the approvers of the team;
  that holds only after an organisation sets an approver group in the rule's decision.
- It matches a push that names `main` or `release/*`, alone or as the target of a refspec (`HEAD:main`). It does not
  match `+main`, `refs/heads/main`, `--all`, `--mirror`, a push without a branch name, or a default branch with
  another name such as `master`. Those fall to the default for publishing, which is Ask unless the foundation or the
  organisation changes it. An approver group set in the rule's decision does not receive them.

Licence: Apache-2.0 (ADR 0010, point 4).
