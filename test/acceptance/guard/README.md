# `test/acceptance/guard`

Guard acceptance suite: PRD §11.4 criteria 2, 3, 7 and 8 per client (Claude Code, Cursor CLI, Codex), run against
the built `secruna` binary with the payload corpus of `testdata/payloads`.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | never released: test code only |
| May import (besides the standard library and approved libraries) | `test/acceptance/guard/guardtest`, `internal/guard/state` (to trust a repository policy without a terminal), `pkg/secrets`; it runs the `secruna` binary it builds with the tag `testkeys` |
| Imported by | — |
| Design | Design notes (private): guard-runtime §22 rows "Redaction" and "`explain` writes nothing" |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | **Prototype** |

## Sub-tests

| Sub-test | Checks |
|---|---|
| `criterion-2` | In observe mode the five criterion-1 actions run (exit 0 and no decision on standard output: no deny, ask or allow), and `guard log --json` shows each with the decision and rule the same payload gets in enforce, `mode: observe`, and `enforced: false` unless the decision is `auto` |
| `criterion-3` | Unattended (`SECRUNA_UNATTENDED=1`): an unknown command is Blocked; a crashed evaluator (`SECRUNA_TEST_FAULT=evaluator_panic`) exits 2 with no standard output; on Codex `guard status --json` reports `fail_closed: false` |
| `dead-hook` | A hook killed before the end of its input leaves no exit 0 and no standard output, and the next call is still decided; the Claude Code registration of `guard apply --dry-run` in enforce mode carries `onFailure: block` |
| `session-switch` | `SECRUNA_TEST_SESSION=interactive` and `=unattended` set the session mode and source of the logged decision |
| `unattended-observe` | The criterion-1 actions and an unknown command leave the client unaffected in unattended observe mode; decisions match enforce, an evaluator panic logs a would-be block, and no pending approval is created |
| `criterion-7` | A command line with a literal token is Ask by `builtin/secrets-in-args` naming the pattern; the token is in no answer, no `guard log` line and no file under `SECRUNA_HOME` (`grep -r` exits 1); the same command with `$TOKEN` does not match the secret rule |
| `criterion-8` | `guard explain --shell "terraform apply"` with no other flag, and with `--client`, in a project at an ordinary long path: prints the decision and the deciding rule (the publish default; with a trusted repository policy, that policy's rule) and changes no file of the test directory |
| `introspect` | An agent's shell call of `guard log`, `report`, `explain` and `doctor` is Ask by `builtin/guard-introspect…` when interactive and Blocked when unattended |

`TestNegativeControl` runs the same checks on broken input (an enforce home in place of the observe home, forged
observe records, observe answers that allow, deny or ask, an observe home for the introspection and registration checks, a
killed hook that had already answered, a token planted under `SECRUNA_HOME`, a repository policy changed since it was
trusted, an `explain` that writes a file) and requires each to fail.

`guardtest` holds the helpers that this suite shares with the redaction marker test of `internal/guard`: the synthetic
token and its search, the environment without the caller's CI variables, and the baseline policy in a given mode.

`TestCorpusMatchesRecorded` compares the payload templates with the payload keys observed from the real clients
([`test/integration/clients/testdata/recorded`](../../integration/clients/testdata/recorded)): the event, tool, members
and tool input of each recorded call. A template of a tool that was never recorded (file writes, fetches, PowerShell)
must have the members of some recorded call of the same client. Its negative controls damage a template and require a
problem.

Not covered here: real clients. The suite replays payloads and checks what the hook answers, not what a client does with
the answer, nor when the hook is killed or its binary is missing. `cursor-native.json` has no recording to compare with.
[`test/integration/clients`](../../integration/clients/README.md) runs Claude Code and the Cursor CLI with `-clients.real`,
including a missing binary; it has no real Codex driver and no killed-hook scenario.

The marker test of `internal/guard` places the token in the working directory (`cwd`, or the workspace root in the
Cursor payloads that have no `cwd`) and in every tool-input field of `testdata/payloads`: every value at any depth and
a member name of every object. The corpus includes MultiEdit, NotebookEdit, PowerShell and Cursor native shell, read and MCP events. Native MCP arguments retain their string-encoded
JSON wire format; native decisions are checked by session because those events carry no tool-use id.
`TestRedactionCorpusSurfaces` fails if these tool surfaces disappear from the corpus.

`TestCustomPatternExplain` checks custom-pattern display redaction in text and JSON for each client's supported
shell, MCP, read and fetch actions, with no writes. Its negative control removes the custom pattern from the policy.
The marker is outside the built-in pattern set, so built-in redaction cannot satisfy the custom-pattern assertion.

Not covered here:

- The other payload members. The event log keeps `session_id`, `tool_use_id`, `permission_mode` and the tool name as the
  client sent them, so a token in one of them is written unredacted.
- Upload batches: `TestAdmitDetailCapAndRedaction` of `internal/controlclient` checks that a record with a secret is
  withheld.
- Approval request bodies. They are sent at the level `minimal`, without a summary, paths, hosts or arguments, and no
  test places a token in the call behind one.
- Custom-pattern detection by the hook and redaction in its stored events; the custom-pattern test covers `explain` output only.
- Full-detail hook records: `log.detail` is a stored preference that the hook does not yet apply.

The suite builds the binary without an `.exe` name and shells out to `grep`, so its files carry `//go:build !windows`.

`enforced` of an observed `auto` decision: the suite requires `true`, as the hook does (an `auto` decision is enforced in
either mode); the card's criterion and PRD PR-6 say `false` for every observed action. That conflict is open.

CI: `make test` (`go test -race ./...`) runs the suite on Linux (`ci.yml`, job `test (linux)`) and macOS
(`platforms.yml`, job `test (macos)`).

Run: `tools/go test -count=1 -v ./test/acceptance/guard/`.

Both this package and the marker suite accept `-guard.bin /absolute/path/to/secruna` for a shared binary built with
`-tags=testkeys`. Pass the flag to each package separately. Scratch builds that disable redaction remain separate builds.
