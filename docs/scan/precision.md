# Precision review

The precision of the rules is reviewed per release on the labelled fixture corpus and on public repositories
reviewed by hand; the Scan v0.1 results are in the [precision baseline](../release-notes/v0.1.0-precision.md). The CI
rule families of Scan v0.2 have fixture results only and ship with confidence `low`.

## CI systems in the next review

The plan for the next review adds the four CI systems to the list of reviewed repositories, with a target of ten public repositories per system. <!-- claim: CLM-scan-precision-ci-plan -->

| System | A selected repository contains | Rules reviewed | Target |
|---|---|---|---|
| GitLab CI | `.gitlab-ci.yml` with a job that runs an agent CLI | SCN-621 to SCN-628 | 10 repositories |
| Azure Pipelines | `azure-pipelines.yml` or a file under `.azure-pipelines/` with a job that runs an agent CLI | SCN-631 to SCN-639 | 10 repositories |
| Bitbucket Pipelines | `bitbucket-pipelines.yml` with a step that runs an agent CLI | SCN-642 to SCN-648 | 10 repositories |
| CircleCI | `.circleci/config.yml` with a job that runs an agent CLI | SCN-652 to SCN-658 | 10 repositories |

The ranges include the unused ids SCN-623, SCN-633, SCN-643 and SCN-653, which have no rule.
What each family checks per system is in [CI recipes](../ci/README.md#rule-families-per-system). The rules cannot
produce real-world findings until the scan engine reads these pipeline files, so the review needs either that
engine change or a run of the rules through the rule-test harness over the selected repositories.
