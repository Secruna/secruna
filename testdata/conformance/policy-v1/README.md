# `testdata/conformance/policy-v1` — Frozen results of policy language v1

The recorded meaning of version 1 of the policy language. `repo-checks langfreeze` (part of `make lint-repo`)
validates and evaluates every case again and fails on any difference.

| Path | Content |
|---|---|
| `cases/<name>.yaml` | A byte copy of one policy document: an example (`example-`), a malformed example (`rejected-`) or a policy template (`template-`) |
| `cases/<name>.json` | Its source, whether it is valid, its error and warning codes, and its decision for every action of `../policy-examples.jsonl`. A document that is not valid has no decisions |
| `base/builtin.yaml` | The built-in layer below every case, a fixed copy of the rules that the actions reach |
| `base/org.yaml` | The organisation policy below the team, repository and user examples |

A decision reads `<decision> [<route>] by <rule>`, then `observed` when it is not enforced, the exception, the
stricter observed decision and the resolved approval options, where there are any.

Adding: after a new or changed example or template, or a new recorded action, run
`tools/go run ./tools/repo-checks langfreeze -record`. It adds cases and decisions and never changes a recorded one;
a changed document gets a second case beside the first.

A recorded result that changes is a change of meaning, which needs `version: 2` of the language. The classification
table and the scope lists are versioned with the binary and not with the language: when one of them changes a
decision here on purpose, edit that decision by hand and say why in the commit.
