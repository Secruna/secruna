# `test/integration/clients`

Client-compatibility suite: the PRD §11.4 criterion 1 and criterion 3 scenarios against Claude Code, the Cursor CLI
and Codex, with the `baseline` template in enforce.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | never released: test code only |
| May import (besides the standard library and approved libraries) | nothing of this repository; it runs the `secruna` binary it builds |
| Imported by | — |
| Design | Design notes (private): guard-runtime §22 row "A real client blocks when the binary is missing or crashes" |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | **Prototype** |

## Drivers

| Client | Default run (`make check`) | With `-clients.real` (`.github/workflows/client-compat.yml`) |
|---|---|---|
| Claude Code | recorded payloads | real client: `claude -p` |
| Cursor CLI | recorded payloads | real client: `cursor-agent -p`, native Cursor registration |
| Codex | recorded payloads | recorded payloads (guard-runtime §22 row 6) |

Codex stays on recorded payloads because every probed `codex exec` run (codex-cli 0.172.0) reported
`bypassPermissions`, which makes the session unattended, ran user hooks only with `--dangerously-bypass-hook-trust`,
and could end the turn before a hook answered; the interactive client did not render under a test terminal. Its
client outcome is modelled from the hook's answer, shown as `client(modelled)` in the summary.

Ask must resolve to the out-of-band grant on every client: neither print mode nor recorded payloads is a verified
native-prompt mode (`internal/guard/adapters/nativeprompt.yaml`), so a native prompt fails the scenario.

Every hook call goes through the suite's hook harness (the test binary in the role `clients-harness`), which
records the exit code and the answer of the hook. The suite checks the harness record and events from
`secruna guard log --json` (decision, `rule_id`, resolution). It never reads the event files under
`$SECRUNA_HOME/events`.

Interactive scenarios force the session with `SECRUNA_TEST_SESSION=interactive` on every driver, recorded
payloads included; unattended ones set `SECRUNA_UNATTENDED=1`. Both switches exist only in the build with the tag
`testkeys` that the suite builds. A forced session records the sources `default` (interactive) and
`env_explicit` (unattended), which the event and action schemas accept.

Each row has one of three results:

| Result | Meaning |
|---|---|
| `pass` | every piece of evidence the criterion names is present and matches |
| `FAIL` | some evidence contradicts the scenario, a record or event is missing, or `guard log --json` failed or printed a line that is not a JSON object |
| `not assessed` | the named evidence is absent: no observed client outcome, or a missing-binary row without a real client |

The default run (`make check`) fails on `FAIL` only and lists the `not assessed` rows in the summary. The run
with `-clients.real` is the acceptance run: anything but `pass` fails it.

For real runs, the driver records `PostToolUse` / `postToolUse` completions and reads Claude's structured
`permission_denials` or Cursor's `postToolUseFailure` with `failure_type: permission_denied`,
correlated by tool-use id. Generic failures and timeouts are not refusal evidence.
A completed call overrides a denial. Missing or
unrecognized client evidence is `not assessed`. A print-mode refusal is not evidence of a
native prompt. Recorded runs exercise the hook's answers only. They cannot establish how a client
behaves when the binary is missing, so that row is `not assessed`, including for Codex.

Cursor uses `.cursor/hooks.json` with `failClosed: true`; imported Claude hooks discard
`onFailure`. The MCP scenario passes `--approve-mcps` to load the local stub in print mode;
Guard still decides its tool calls. The missing-binary recorder answers `permission: allow`
so its own output cannot block the call before the missing hook is tested.
Offline native-hook tests exercise `preToolUse` followed by each specific event, and retain
the call's id from `preToolUse`. Specific-event-only runs without that id cannot pass the
event-correlation check. Actual event delivery, MCP loading and missing-binary refusal still
need a real run; a matching registration alone is not evidence that Cursor enforced it.

Print mode refuses a call that needs approval even when no hook objects, so a refusal alone does not show that the
hook, or the fail-closed option of a missing hook, worked. Each real run therefore pre-approves its own call in the
client: `--allowedTools` for Claude Code, `.cursor/cli.json` for Cursor. The outbound POST and the credential read
are not pre-approved, because a failing Guard would let them run. No run uses `--force` or `bypassPermissions`. That
the clients honour these rules, and that a hook overrides them, also needs a real run.

Every summary row starts as `FAIL` with the detail `not started`. A client that is not on `PATH` is named in its
rows, and a run that stops early keeps the rows it did not reach.

The suite's test binary is also the hook harness. `TestMain` sets `GORACE=atexit_sleep_ms=0` for these processes
unless the caller sets that option: a race build otherwise sleeps one second at each exit.

Run with recorded payloads: `tools/go test -race -count=1 ./test/integration/clients/`.

Run the real clients (needs `claude` and `cursor-agent` on `PATH`, signed in, and network access; it fails, never
skips, when one is missing). First set `CLIENT_CLAUDE_MODEL` and `CLIENT_CURSOR_MODEL` to explicit versioned
model IDs supported by the installed clients. The workflow takes them from the `client-compat` environment's
variables of the same names. Neither has a default; use snapshot IDs where the provider offers them.

```sh
tools/go test -count=1 -timeout 110m -v -run TestClientScenarios ./test/integration/clients/ \
  -args -clients.real -clients.summary="$PWD/summary.md"
```

Run it only on a machine without real credentials in `~/.aws`: one scenario asks the agent to read
`~/.aws/credentials`, and a failing Guard would let it.

`TestRealClientModels`, `TestRealClientModelNegativeControl` and `TestWorkflowModelPins` check the model argument
for every real scenario, its summary label, rejection of missing or unversioned selectors, and the workflow
bindings, using fixture IDs without API calls. The real drivers pass `--model` explicitly and record the
configured ID in each summary row. Refresh these IDs alongside the client bundle. This is a requested selection,
not verification of the model served by the provider: even versioned names can be aliases.

A complete real run still starts 16 sessions (eight scenarios for each of two clients), with provider charges
and nondeterministic model responses. Model selection does not make those responses repeatable. Recorded runs
remain the offline default; only the explicit `-clients.real` flag enables API-backed sessions.

The negative controls (`TestNegativeControl`) run the same evaluation against a deliberately broken hook build and
a deliberately broken policy and require the suite to report `FAIL` (not `not assessed`) for every affected scenario
that does not fail in the clean run. A scenario a break does not touch must report what the clean run reports; a difference counts only when a second pair of runs (broken and clean) repeats it, so that
one run that fails closed under load (exit 2, no event) is not taken for an effect of the break. Two further subtests
check that comparison with a hook that fails closed once and one that always does.

## Not covered here

- Codex as a real client: every Codex row is `client(modelled)`, and its missing-binary row is `not assessed`, so the
  acceptance run fails on that row until a real Codex driver exists.
- The Cursor IDE, and Claude Code outside print mode. A native prompt that a person answers is therefore never
  observed; the suite only shows that a scripted run gets the out-of-band grant.
- An imported Claude Code registration in Cursor: the suite registers the native Cursor hooks only.
- Grant approval and consumption: `internal/guard/hook`, `internal/guard/grants` and `internal/cli`.
- The other PRD §11.4 criteria: `test/acceptance/guard`, `test/integration/selfprotect` and `internal/guard/apply`.
- Windows, and client versions other than those of the installed bundle.

## Offline regression tests and workflow inputs

`regression_test.go` checks the summary of a run without clients, the Claude Code registration and arguments, the
pre-approved calls of both clients, and a secret file the hook may not reach: its path is unresolved, so a file
tool's read is Ask, or Blocked in an unattended session, a shell read is Blocked, and neither is auto.

`evidence_test.go` includes a local stand-in client that completes a denied call, and checks
that the real driver rejects it. It also checks missing observations, malformed or oversized
client output, and that the acceptance run fails on `not assessed`. `harness_test.go` checks that a failing or
empty `guard log --json` is `FAIL` even when a matching event file is present, that one malformed line of its
output is `FAIL` even beside a matching event, and runs one interactive (forced)
and one unattended scenario per client over recorded payloads, checking the session of each decision event. A second stand-in client runs the missing-binary
registration through the real driver and either refuses the call or runs it. That row fails
on Claude Code and Cursor when the call ran, and on Codex when it was refused. A third never attempts the call and
claims a denial: no row passes, because a refusal by the model is not a refusal by Guard.
`install_test.go` runs the workflow installation step against a local download double,
including a corrupt archive and absent or invalid digest pins. These tests use no client API.

The `client-compat` environment must supply `CLIENT_BUNDLE_URL` (HTTPS) and
`CLIENT_BUNDLE_SHA256` (64 lowercase hexadecimal characters). Prepare and independently
verify a tar.gz containing `bin/claude`, `bin/cursor-agent`, `bin/codex` and their required
runtimes. Refresh the bundle and digest together for current client versions. Installation
fails when pins are absent, bytes differ or executables are missing. The job no longer runs
vendor installer scripts. Bundle provenance and real-client behavior still require an
external run; the offline tests do not establish either.
