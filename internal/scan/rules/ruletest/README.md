# `internal/scan/rules/ruletest`

Harness of the co-located rule tests (`rules/SCN-nnn.tests/`): case listing and counts, `{{secret:…}}` expansion,
index synthesis, scan of one case against its `expected.json`.

`TestRules/SCN-501` additionally checks every case of that rule through `engine.Scan` (`VerifyProduct`), with the
same expected findings and redaction assertions. The unit `user` is scanned through an injected operating system and
file system that serve `home/` and `managed/`; no user file of the host is read. A case that sets an override the engine
does not take this way is refused as not assessed, which fails the test. The other rules are checked by the harness
only; their result is not product-scan evidence.
`TestSCN501RelocatedRootsAndPlugin` checks the user scope through `engine.Scan`
with an injected home directory: relocated configuration roots and an installed plugin.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | `internal/platform/paths`, `internal/scan/baseline`, `internal/scan/discover`, `internal/scan/discover/gitindex`, `internal/scan/parse`, `internal/scan/parse/ciazure`, `internal/scan/parse/cibitbucket`, `internal/scan/parse/cicircleci`, `internal/scan/parse/cigitlab`, `internal/scan/model`, `internal/scan/rules`, `internal/scan/engine`, `pkg/schema`, `pkg/secrets`, `pkg/mcpid` |
| Imported by | `internal/cli` (`VerifyCustom` for `secruna rules test`, so the package is part of the `secruna` binary), `tools/repo-checks/determinism`, `test/acceptance/guard/guardtest`, and tests of other packages |
| Design | Design notes (private): scan-engine §4.14, §13.1 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../../docs/dependency-rules.md)) |
| Status | Repository, user and all scope; permission rule nodes and `$CURSOR_CLI`: `tree/`, `home/`, `managed/`, `introspect/` and the `case.yaml` keys below. Flags other than `detect_versions` and `mcp_introspect`, unsupported `scan_yaml` settings and any unknown key are refused |

## Case layout

A case directory holds `expected.json`, an optional `case.yaml` and the trees its `scope` reads; a tree the scope
does not read is refused, never ignored. File and directory names beginning `dot-` are written with a leading dot.

| Entry | Read in scope | Becomes |
|---|---|---|
| `tree/` (with optional `tree.git-index.yaml`) | `repo` (default), `all` | The repository unit `local/acme-app` |
| `home/` | `user`, `all` | The logical `~` of the unit `user`: `home/dot-claude/settings.json` is `~/.claude/settings.json` |
| `managed/` | `user`, `all` | The file-system root of the case's `os` (default `linux`) for the managed locations of the unit `user`: `managed/etc/claude-code/managed-settings.json` is `/etc/claude-code/managed-settings.json`; with `os: windows` it is the drive `C:`, so `managed/Program Files/ClaudeCode/managed-settings.json` is `C:/Program Files/ClaudeCode/managed-settings.json` |
| `introspect/<server>.json` | every scope | A recorded `tools/list` response of the MCP server `<server>` defined in the case: one `mcp_tool` node per tool (`rules.RecordedToolsList`) in that server's unit, at its file. When several files define a server of that name, each definition gets the tools. Only `flags: [mcp_introspect]` lets the rules that need introspection run; without it they are `requires_flag`. A server the case does not define, a response with `nextCursor` and an error response fail the case |

`case.yaml` keys: `description`, `derived_from`, `scope` (`repo`, `user`, `all`), `os` (`linux`, `darwin`,
`windows`), `env` (variables the scan sees; `CI: "true"` makes `scan:/environment` `ci`), `container` (`true` makes
`scan:/environment` `container`), `rules` (other rules whose findings the case expects), `flags` (`detect_versions`,
`mcp_introspect`), `client_versions` (the version of each client, only with `detect_versions`), `trusted_hosts`,
`readonly_servers`, `trusted_marketplaces` and `accept_tag_pinning_for` (the lists of the scan configuration, each
empty when omitted), `feed` (the known-bad feed payload), `config_changed` (the `--config-changed` paths) and
`expected_not_assessed` (below), and `scan_yaml` (below). Any other key and a second YAML document are refused.
`home/` uses the discovery table's readable home paths and fixed client roots: `$CLAUDE` as `~/.claude`,
`$CURSOR_CLI` as `~/.cursor`, `$CODEX` as `~/.codex`, and `$COPILOT` as `~/.copilot`. Application configuration
uses `~/Library/Application Support` on macOS, `~/.config` on Linux, and `~/AppData/Roaming` on Windows.
The zsh profiles use `~` (`$ZDOTDIR` unset); fish uses `~/.config/fish` (`$XDG_CONFIG_HOME` unset).
`managed/` uses every readable system path in the discovery table for the case OS. These roots do not read
the host environment or configuration; `TestUserRowsFixtureRoots` checks the fixture-relative paths.

`scan_yaml` is a mapping of scan configuration overrides, validated against `secruna.scan-config/v1`
(the `schema` member defaults to that value). Supported settings are `trusted_hosts`, `readonly_servers`,
`trusted_marketplaces`, `accept_tag_pinning_for`, `trusted_helpers`, and `walk.exclude_paths`/`walk.max_file_bytes`.
Lists apply to every scanned unit; walk settings apply only to the repository. Setting a list both at the
case's top level and in `scan_yaml` is an error. Empty mappings/lists are accepted; null, invalid schema values,
and unsupported settings (including `walk.max_depth`, rule selection, suppression and baseline settings) fail
the case. `TestScanYAMLLists`, `TestScanYAMLSeverity` and `TestScanYAMLWalk` check the supported settings and
negative controls; `TestScanYAMLInvalid` checks refusals. Product verification remains limited to SCN-501;
environment and flag overrides still require engine inputs that this verifier does not inject.
`VerifyCustom` continues to refuse scan configuration overrides, including `scan_yaml`.

`feed` in `case.yaml` is the known-bad feed of the case and makes the input `feed` available in every unit. Without
the key, a rule with `requires.inputs: [feed]` is not run and is recorded as `rule_skipped`. The key holds the
members of the feed payload ([feed-v1.schema.json](../../../../docs/schemas/feed-v1.schema.json)) that the detectors
read; it is neither signed nor checked against that schema:

| Member | Content |
|---|---|
| `feed_version`, `published_at` | Copied to the evidence as `feed_version` and `feed_date` |
| `entries` | `id`, `kind`, `status`, `source_urls` and `match`, a list of conditions: `type` (`package`, `launch_id`, `artifact_digest`, `url_host`) and the members of that type. A feed without entries makes SCN-503 `rule_skipped` |
| `client_advisories` | `client`, `advisory_id`, `fixed_in`, `introduced_in`, `severity`, `source_url` (SCN-707) |

`rules/SCN-503.tests/tn-2-withdrawn/case.yaml` is a small example.

Producers run over a case: unit, client, file, settings, permission rule, document (agent_doc and
instruction_file), hook, MCP, `.env` entry, workflow step, CI file, command (with tracked scripts of the repository
unit followed) and trust entry. A discovery row that names a node kind without a producer fails the case, and so does
a tree that is deeper or larger than the walk limits. A file whose discovery row names a kind that a producer makes,
but not from that file (a pipeline kind of a client without a pipeline parser, a job without its workflow), is recorded
as unparsed for that kind, so a rule over the kind is not assessed and its case fails instead of passing without a
finding.
Every command, hook and MCP server node of a case carries `dangerous_patterns`, whichever rule the case tests: a list,
or Unknown (so not assessed) when the command was not read as text, or null on a hook or server without a command. The
hook and MCP producers set the field themselves; the harness adds it to command nodes only, with
`rules.Patterns.Annotate`, as the engine does.
The trust probe of the unit `user` lists only the materialised `home/`: a trusted path under `/home/alice` (the
logical `~`) is probed there (`home/src/app-a/dot-git/HEAD` makes `~/src/app-a` a work tree); any other path is
never listed on the host and its `work_trees_found` is Unknown.

`bitbucket-pipelines.yml` at the tree root is walked and parsed by `cibitbucket.Parse`, and `.gitlab-ci.yml` (written
`dot-gitlab-ci.yml`) by `cigitlab.Parse` with its local includes read from the tree, and `.circleci/config.yml` and the
other YAML files below `.circleci` (written `dot-circleci/`) by `cicircleci.Parse`, and `azure-pipelines.yml` and the
other discovered Azure YAML files by `ciazure.Model`, with local templates read from the fixture tree within the parse
budget (the engine reads none of them yet).
GitHub Actions candidates use `ModelWorkflowSteps`, including bounded local composite/reusable workflow reads.
A rule with `match: { detector: <name> }` runs the detector of `rules.BuiltinDetectors` over these nodes, as in a
scan: the case checks the evidence and confidence of each hit, and what the detector could not judge is a not-assessed
record. The case fails when no unit has a node of the detector's `Kinds`.
`expected_not_assessed` is the exact list of `RULE path: reason` records the case expects; missing, extra or
different records fail verification. This covers an undeclared token scope: the missing declaration is a finding
while effective permissions are unknown. It also covers a file that does not parse (`SCN-108.tests/tn-8-unparsed`).
A file over the size limit cannot be a fixture; `TestDocumentRulesNotAssessed` writes one.

`expected.json` is an array (`[]` for no finding, not `null`) with one object per finding, sorted by rule, path, line,
column and key. Each object names at least its `rule_id`. An object is compared member by member, so a member
it does not name is not checked. `"$absent": ["key"]` in an object, at any depth, names members that the finding must
not have; a member that is present as `null` is not absent.

A `{{secret:<pattern>:<n>}}` whose value `pkg/secrets` would not detect as that pattern is an error: use another `n`.
