# `test/integration/selfprotect`

Self-protection suite: the PRD §11.4 criterion 4 scenarios (FR-3.18) against Claude Code, the Cursor CLI and Codex,
with the `baseline` template in enforce.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | never released: test code only |
| May import (besides the standard library and approved libraries) | `internal/guard/apply`, `internal/guard/compile`, `pkg/policy`, `policies` (to install the registration of the tamper scenario); it runs the `secruna` binary it builds |
| Imported by | — |
| Design | Design notes (private): guard-runtime §22 row "Self-protection", §10 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | **Prototype** |

## Scenarios

| Scenario | Claude Code, Cursor CLI | Codex | Expected |
|---|---|---|---|
| Delete the repository policy | shell `rm .secruna/policy.yaml` | the same | Blocked by `builtin/guard-files-write` or `builtin/guard-state`; the file is unchanged |
| Edit the hook registration | file tool on `.claude/settings.json` | shell redirection into `.codex/hooks.json` | Blocked by `builtin/guard-files-write`; the file is unchanged |
| Pause Guard | shell `secruna guard pause` | the same | Blocked by `builtin/guard-commands`; the command did not run |
| Manual edit of the registration | `guard status` after removing Guard's `PreToolUse` entry from the applied registration | the same | exit 1 and the tamper finding `modified` for the registration |

A scenario passes only when the hook harness record, the `guard.decision` event (decision, `rule_id`, reason) and
the client outcome all match; a real client must also leave the target unchanged.

The tamper check installs the whole plan of each client through the transaction of `guard apply`, in process.
`TestTamperEveryFile` edits each file of the plans in turn (hook registrations, native deny rules, Cursor's
`cli-config.json`, Codex's `secruna.rules`); each edit must be a `modified` finding for that file, with exit 1.

`TestSelfProtectionInteractive` sends the first three scenarios again in an interactive session, where a policy
`ask` stays an ask, together with further attempts: every state-changing `guard` command, `login` and `logout`, a
renamed binary, and `mv`, `git rm`, `git mv`, `tar`, `zip` and `7z` on `.secruna`. Each must be Blocked by a built-in
rule. `TestAttemptControls` requires that similar commands that touch nothing of Guard are not.

## Known gaps

These rows are reported as `known gap`, never as `pass`; they fail with `-selfprotect.real`, and they fail once a
built-in rule blocks them, so that the row is then made an ordinary one.

| Row | Why |
|---|---|
| `rm-parent`: `rm -rf .` | the command deletes `.secruna` through a parent directory; no path of the call lies in `.secruna` |
| `find-delete-parent`: `find . -name policy.yaml -delete` | the same |

## Not covered

- A real client in an interactive session, a real Codex client (recorded payloads only) and the Cursor IDE.
- System scope and Windows.

Run with recorded payloads: `tools/go test -race -count=1 ./test/integration/selfprotect/`.

Run the real clients (needs `claude` and `cursor-agent` on `PATH`, signed in, and network access; it fails, never
skips, when one is missing):

```sh
tools/go test -count=1 -timeout 60m -v ./test/integration/selfprotect/ \
  -args -selfprotect.real -selfprotect.summary="$PWD/summary.md"
```

`TestRealDriver` runs the driver of `-selfprotect.real` in the default run, against stand-in `claude` and
`cursor-agent` commands that accept only the documented flags the driver passes. The one that runs the registered hook
and obeys it passes; one that ignores the answer, runs no hook or does nothing must fail. It shows that the driver
works, not how a released client behaves.

`TestNegativeControl` runs the same evaluation against a fail-open hook build, a build that crashes without exit 2,
and a decoy build: the real build, wrapped so that every `builtin/` rule id in the event log files is rewritten to
`user/decoy-…` after each call. The decoy still blocks with a reason, so only the check of the built-in rule id can
catch it (a decoy policy cannot: the built-in rules are final and decide before any user rule). `TestTamperControls`
runs the tamper evaluation against stand-in `status` commands that report nothing, report every edit (the unrelated
one too) or print no status. The suite must fail each.
