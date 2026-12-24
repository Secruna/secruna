# `policies` — Policy templates and the policy catalogue

The policy catalogue: the templates `baseline`, `strict` and `unattended`, which `internal/cli` embeds for
`secruna guard init --template`, the add-on `protected-branches`, and the manifest `catalogue/catalogue.yaml` that lists the
four with a name, a description, a kind (`foundation` or `add-on`) and a version. It also lists the earlier versions, whose
files are in `catalogue/archive/`.

| | |
|---|---|
| Licence | Apache-2.0 |
| First release | Guard v0.1 (G1) |
| Design | Design notes (private): policy-language Part A (documents) and Part D (catalogue manifest) |
| Status | Templates, add-on and manifest in place; every rule carries a `title` and a `description` |

Changing a policy file, comments included (the version check hashes the bytes of the file, so one version always means
one text):

1. If a release shipped the current version, archive it first: copy the unchanged file to
   `catalogue/archive/<id>.<version>.yaml` and add a manifest entry with the same `id` and `kind`, that `version` and
   that `file`. An organisation can then stay on the earlier version. An archived file never changes.
   Then raise the `version` of the entry whose file is `<id>.yaml` in `catalogue/catalogue.yaml`, and update the list
   that `TestCatalogueManifest` expects.
2. Record the new hash, and rewrite the `.names` goldens, which hold the version and every title and description:
   `tools/go test ./policies -run 'TestCatalogueVersions|TestCatalogueRuleNames' -update`.
3. For a template, a change other than a rule's title or description also needs
   `tools/go test ./pkg/policy -run TestNamesKeepCompiledBytes -update-names`.
4. Review the diff of the golden files. In `testdata/catalogue.sum` only a new line may appear.

`testdata/catalogue.sum` keeps one line per shipped `(id, version)`; a recorded line is never changed, so a file that
changes without a version bump fails the test. The tests also refuse a second line for a recorded `(id, version)` and
a version between 1 and the newest that has no line or no manifest entry, and an archived file whose hash is not the
recorded one. They cannot detect a recorded line rewritten in place; a review of
`testdata/catalogue.sum` must.

The `.decisions` goldens change only with a decision or with the list `conformanceActions` in `catalogue_test.go`.
After adding an action, run `tools/go test ./policies -run TestCatalogueDecisionsUnchanged -update` and check that the
diff only adds lines: a changed line is a changed decision.

`protected-branches` version 2 has two rules:

| Rule | Matches |
|---|---|
| `push-protected-branch` | A push that names `main` or `release/*`: alone, as `heads/…` or `refs/heads/…`, as the target of a refspec (`HEAD:main`, `HEAD:refs/heads/main`), each also with a leading `+`. A push of every branch: `--all`, `--mirror`, `--branches` and their shortened forms, the refspecs `:` and `+:`, and a refspec with a `*` |
| `push-from-protected-branch` | Any push while `main` or a branch under `release/` is checked out, so also `git push`, `git push origin` and `git push origin HEAD` |

Both match too much rather than too little: a refspec with a `*` for other branches asks, and so does
`git push origin feature/x` while `main` is checked out, because the words do not tell a remote from a branch.

Limits of `protected-branches` version 2:

- Its rules ask the developer (`then: ask`, route self). The descriptions name the approvers of the team; that holds
  only after an organisation sets an approver group in the decision of both rules.
- It does not match a default branch with another name such as `master`, a push without a branch name from another
  branch whose upstream or `push` configuration targets a protected one, or a push without a branch name in another
  directory (`git -C`). The branch is the one of the working directory that the client reports; a detached HEAD
  has none. Those pushes fall to the default for publishing, which is Ask unless the foundation or the organisation
  changes it. An approver group set in the decision of the rules does not receive them.

Licence: Apache-2.0 (ADR 0010, point 4).
