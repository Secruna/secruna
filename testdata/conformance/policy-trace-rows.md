# Policy trace rows

Design notes, private: policy-language A.12.

### A.12 The ten examples in the final syntax, traced

| Example · row | Requirements document | Final semantics | Resolution |
|---|---|---|---|
| 1 · rows 5, 6 | `blocked` by `protect-secrets` | `blocked` by `builtin/secrets-read` | Same decision. The template no longer repeats the built-in protection (A11) |
| 1 · row 12 | observe: runs, "would be blocked" | record `decision: blocked`, `enforced: false`, `mode: observe` | Same |
| 2 · rule `protect-secrets` | `path_in: secrets` | `path_any_in: secrets` | A2: `cat .env README.md` must also match |
| 2 · rule `push-protected-branch` | `args_match: ["main", "master", "release/*"]` | adds `"*:main"`, `"*:master"`, `"*:release/*"` | A refspec `HEAD:main` is one word; without the extra patterns it would not match |
| 2 · rows 7, 8 | unattended: `feature/x` blocked, `main` stays ask(approvers) | identical | The unattended transform applies to the combined result, not to each rule; otherwise row 8 would be `blocked` |
| 3 · row 5 | `git push` blocked by the unattended default `publish` | blocked by `un-no-network-programs` (the classification table gives `git push` the tag `network` and the remote's host, which is outside `registries`) | Same decision; a rule matched, so the default is not consulted |
| 3 · row 10 | internal error → blocked by `on_error: block` | blocked by the failure rule (always in unattended) | A7 |
| 4 · identity | `sha256:6b1f…c9` | `sl1:…` | A3 |
| 4 · row 10 | blocked, `identity_mismatch` | `blocked` by `default/mcp.unlisted`, compile note `identity_mismatch` | Same |
| 5 · row 5 | Write `.claude/settings.json` → ask(approvers: platform) | **`blocked` by `builtin/guard-files-write`** | Corrected expectation. `.claude/settings.json` can disable every hook (`disableAllHooks`) and is in the protected set of FR-3.18, which no policy can relax. Other agent-configuration files (`.claude/agents/*.md`, `.mcp.json`, `AGENTS.md`) give ask(approvers: platform) as written; the example test uses `.claude/agents/reviewer.md` |
| 5 · rule `agent-config-protected` | `path_in: agent_cfg` | `path_any_in: agent_cfg`, `path_op: write` | A2; and the rule should not fire on reads such as `cat .mcp.json` |
| 5 · row 10 | write through a symlink into `~/.ssh` → blocked, "built-in protection" | `blocked` by `builtin/secrets-read` | Same |
| 6 · rule `net-exfil-blocked` | `host_in: exfil_risk` | `host_any_in: exfil_risk` | A2 |
| 6 · rule `net-other` | `kind: [net_fetch, shell]` with `tags_any` | `kind: shell` | `tags_any` exists only for shell actions, so the rule never matched a fetch (POL-W013). Row 2 is unchanged: a plain-HTTP fetch falls to `default/net_fetch` → ask |
| 6 · row 3 | `npm view react version` → auto by `net-registries` | auto by `default/shell.read` (the classification table entry `npm.read` carries no `network` tag, so `net-registries` does not match) | Same decision |
| 6 · row 8 | `python fetch.py` → auto by `default/shell.local`, "not visible to Guard" | **ask (self) by `default/shell.unknown`**: an interpreter running a file is `unknown` with tag `indirection` (`guard-classification.md`, shells and inline interpreters) | Corrected expectation. The stated limit of PR-22 is unchanged and applies to every command that is classified `local` and opens connections itself (`pnpm test`, `make build`) |
| 7 · `secrets` block | `builtin: { all: true, disable: [high_entropy] }`, `patterns`, `allow_fingerprints` | `disable`, `custom`, `allow` | A6 |
| 7 · rows 1, 2, 5, 7 | cases containing credential-shaped literals | not embedded in the example file | A.8: such cases live in the Go suite |
| 7 · rule `env-dump` | `tags: [credential_access]` | adds `program: [printenv, env, set, declare, export]` | The classifier also tags the expansion of a credential-named variable (`$GITHUB_TOKEN`) `credential_access`; without the narrowing, row 3 (`curl -H "Authorization: Bearer $GITHUB_TOKEN" …`) would be `blocked` instead of following the network rules (it is ask (self) by `default/shell.unknown`) |
| 8 · row 7 | overlay with `docs-read-secrets` rejected at validation | POL-E031; the rejected form is `08c-team-docs-rejected.yaml` (schema-valid, semantically invalid) | Same |
| 8 · rule `docs-push-feature-auto` | `args_match_none: ["main", "master", "release/*", "--force*"]` | adds the refspec forms and `-f` | As Example 2 |
| 9 · exception | `args_match: ["--env", "staging"]`; no `granted_at` | `args_match: ["--env staging"]`; `granted_at: "2026-11-23"` | A9, A10. With the original form row 6 (`--env prod`) would be `auto` |
| 9 · row 8 | classify `git push` as `local` rejected | POL-E027 | Same |
| 10 · `time` | `working_hours` | `windows.working_hours` | A5 |
| 10 · rows 1, 2 | enforced inside an observing policy | `hard` pass: the rule with `mode: enforce` decides; `enforced: true` | Same |
| 10 · row 8 | one observing rule inside an enforcing policy "logs only" | the enforced decision is computed without the rule; for `git push` the product default `shell.publish` then gives `ask` (enforced), and `would` is omitted because it is not stricter | Clarified: a default still applies when the only matching rule observes |
