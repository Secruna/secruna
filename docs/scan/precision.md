# Precision review

The precision of the rules is reviewed per release on the labelled fixture corpus and on public repositories
reviewed by hand; the Scan v0.1 results are in the [precision baseline](../release-notes/v0.1.0-precision.md). The rule
families of Scan v0.2 for GitLab CI, Azure Pipelines, Bitbucket Pipelines and CircleCI have fixture results only.

Every rule of the four families has status `experimental`, confidence `low` and release `scan-0.2`.

## CI systems in the next review

The list of public repositories for the next review is
[`testdata/corpus/precision/repos.yaml`](../../testdata/corpus/precision/repos.yaml). For each of GitLab CI, Azure
Pipelines, Bitbucket Pipelines and CircleCI it records the files a selected repository contains, the rules reviewed and
the number of repositories sought; no repository has been selected yet, so the real-world precision of these rule
families is not assessed. What each family checks per system is in
[CI recipes](../ci/README.md#rule-families-per-system). The rules cannot produce real-world findings until the scan
engine reads these pipeline files, so the review needs either that engine change or a run of the rules through the
rule-test harness over the selected repositories.
