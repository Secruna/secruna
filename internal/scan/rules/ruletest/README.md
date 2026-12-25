# `internal/scan/rules/ruletest`

Harness of the co-located rule tests (`rules/SCN-nnn.tests/`): case listing and counts, `{{secret:…}}` expansion,
index synthesis, scan of one case against its `expected.json`.

`TestRules/SCN-501` additionally checks repository cases without overrides through
`engine.Scan`, using the same expected findings and redaction assertions. Cases
with an explicit OS, user/all scope or configuration overrides report the product
check as not assessed: the harness does not hand its isolated inputs to the engine.
The existing harness still checks those cases; its result is not product-scan evidence.
`TestSCN501RelocatedRootsAndPlugin` checks the user scope through `engine.Scan`
with an injected home directory: relocated configuration roots and an installed plugin.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | `internal/scan/discover`, `internal/scan/discover/gitindex`, `internal/scan/parse`, `internal/scan/parse/ciazure`, `internal/scan/parse/cibitbucket`, `internal/scan/parse/cicircleci`, `internal/scan/parse/cigitlab`, `internal/scan/model`, `internal/scan/rules`, `internal/scan/engine`, `pkg/secrets`, `pkg/mcpid` |
| Imported by | `internal/scan/rules` (tests only) |
| Design | Design notes (private): scan-engine §4.14, §13.1 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../../docs/dependency-rules.md)) |
| Status | Repository, user and all scope; permission rule nodes and `$CURSOR_CLI`: `tree/`, `home/`, `managed/`, `env:` in `case.yaml`. Flags other than `detect_versions` and `mcp_introspect`, and `scan_yaml` overrides, are refused |

## Case layout

A case directory holds `expected.json`, an optional `case.yaml` and the trees its `scope` reads; a tree the scope
does not read is refused, never ignored. File and directory names beginning `dot-` are written with a leading dot.

| Entry | Read in scope | Becomes |
|---|---|---|
| `tree/` (with optional `tree.git-index.yaml`) | `repo` (default), `all` | The repository unit `local/acme-app` |
| `home/` | `user`, `all` | The logical `~` of the unit `user`: `home/dot-claude/settings.json` is `~/.claude/settings.json` |
| `managed/` | `user`, `all` | The file-system root of the case's `os` (default `linux`) for the managed locations of the unit `user`: `managed/etc/claude-code/managed-settings.json` is `/etc/claude-code/managed-settings.json` |
| `introspect/<server>.json` | every scope | A recorded `tools/list` response of the MCP server `<server>` defined in the case: one `mcp_tool` node per tool (`rules.RecordedToolsList`) in that server's unit, at its file. When several files define a server of that name, each definition gets the tools. Only `flags: [mcp_introspect]` lets the rules that need introspection run; without it they are `requires_flag`. A server the case does not define, a response with `nextCursor` and an error response fail the case |

`case.yaml` keys: `description`, `derived_from`, `scope` (`repo`, `user`, `all`), `os` (`linux`, `darwin`,
`windows`), `env` (variables the scan sees; `CI: "true"` makes `scan:/environment` `ci`), `container` (`true` makes
`scan:/environment` `container`), `rules` (other rules whose findings the case expects), `flags` (`detect_versions`,
`mcp_introspect`), `client_versions` (the version of each client, only with `detect_versions`), `trusted_hosts`,
`readonly_servers`, `trusted_marketplaces` and `accept_tag_pinning_for` (the lists of the scan configuration, each
empty when omitted), `feed` (the known-bad feed payload), `config_changed` (the `--config-changed` paths) and
`expected_not_assessed` (below). `scan_yaml` and any other key are refused. In `home/` and `managed/`
only the Claude Code user and managed locations, the `~/…` locations of every client, `$CURSOR_CLI` (as `~/.cursor`)
`$CODEX` (as `~/.codex`, `home/dot-codex/`), the zsh profiles (`$ZDOTDIR` unset, so `home/dot-zshrc`) and the fish
profile (`$XDG_CONFIG_HOME` unset, so `home/dot-config/fish/config.fish`) are matched yet.

Producers run over a case: unit, client, file, settings, permission rule, document (agent_doc and
instruction_file), hook, MCP, command (with tracked scripts of the repository unit followed) and trust entry. Others are not run yet; their files yield only file nodes.
The trust probe of the unit `user` lists only the materialised `home/`: a trusted path under `/home/alice` (the
logical `~`) is probed there (`home/src/app-a/dot-git/HEAD` makes `~/src/app-a` a work tree); any other path is
never listed on the host and its `work_trees_found` is Unknown.

`bitbucket-pipelines.yml` at the tree root is walked and parsed by `cibitbucket.Parse`, and `.gitlab-ci.yml` (written
`dot-gitlab-ci.yml`) by `cigitlab.Parse` with its local includes read from the tree, and `.circleci/config.yml` and the
other YAML files below `.circleci` (written `dot-circleci/`) by `cicircleci.Parse`, and `azure-pipelines.yml` and the
other discovered Azure YAML files by `ciazure.Model`, with local templates read from the fixture tree within the parse
budget (the engine reads none of them yet).
GitHub Actions candidates use `ModelWorkflowSteps`, including bounded local composite/reusable workflow reads.
`expected_not_assessed` is the exact list of `RULE path: reason` records the case expects; missing, extra or
different records fail verification. This covers an undeclared token scope: the missing declaration is a finding
while effective permissions are unknown. It also covers a file that does not parse (`SCN-108.tests/tn-8-unparsed`).
A file over the size limit cannot be a fixture; `TestDocumentRulesNotAssessed` writes one.
