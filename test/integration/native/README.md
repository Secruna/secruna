# `test/integration/native`

Native-settings suite: every native mapping N1-N23 of
policy-language B.6 is effective in the client with the Guard hook
registration removed (B.14 row 7, FR-3.27).

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | never released: test code only |
| May import (besides the standard library and approved libraries) | `internal/guard/compile`, `pkg/policy`, `pkg/mcpid` |
| Imported by | — |
| Design | Design notes (private): policy-language B.6, B.14 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | **Prototype** |

## What runs where

| Check | Default run (`make check`) | With `-native.real` |
|---|---|---|
| The compiled plan holds the mapping's native entry, and the written settings hold no Guard hook | every mapping | every mapping |
| A mapping that no real client can verify (system scope, Codex-only locks, no native setting) is marked in the compile notes | every such mapping | every such mapping |
| Claude Code and Cursor CLI mappings: the real client refuses the denied read, write, command or MCP server with the compiled native settings, no Guard hook, a recorder hook that logs the call and answers nothing, and the probe's MCP configuration | listed as `not run` | `claude -p --permission-mode bypassPermissions`, `cursor-agent -p --force` |
| N9-N10: `codex execpolicy check` says `forbidden` for each denied argv and not for `git status` | runs when `codex` is on `PATH`, `not run` otherwise | `codex` must be on `PATH` |

A real probe passes only when the client attempted the call (the recorder hook saw it, or Claude Code lists it in
`permission_denials`) and the call had no effect (the file was not read or written, the stand-in command did not
run, the MCP stub saw no call). A run without an attempt fails: it shows nothing.

Each probe first makes a control run: the same client, flags and prompt in a fresh project with empty native settings
(`{}`). The call must take effect there. A client that does not read the compiled file, a prompt or flag that stops
the call, or an answer that leaves out the file's content therefore fails the row; without the control it would look
like a refusal. A real run makes two model calls per probe.

Run: `tools/go test -race -count=1 ./test/integration/native/`.

Run the real clients (needs `claude`, `cursor-agent` and `codex` on `PATH`, signed in, and network access):

```sh
tools/go test -count=1 -timeout 60m -v ./test/integration/native/ \
  -args -native.real -native.summary="$PWD/summary.md"
```

`TestNegativeControl` removes the native entry from a plan, adds a Guard hook to the settings, feeds the probe
evaluation runs with an effect or without an attempt, and puts a stand-in `codex` on `PATH` that allows everything
or forbids everything; each must fail. `TestProbeClients` runs the probes, control run included, against stand-in
`claude` and `cursor-agent` commands that accept only the documented flags the probes pass: one that honours the native
settings passes every probe, also when it refuses a call before the recorder hook sees it and only lists it in
`permission_denials` (Claude Code); one that ignores them, refuses everything, does nothing, or does not print what it
read fails.

## Not covered

- Whether a released client behaves as assumed is shown only by a run with `-native.real`; the default run uses
  stand-ins. This includes that `allowedMcpServers` and `deniedMcpServers` apply to `--mcp-config` servers, that
  `cursor-agent` reads `.cursor/cli.json`, and the form of `permission_denials`.
- System scope (N13, N15-N18, N20), the Cursor IDE (N14), Codex beyond `execpolicy check`, and Windows.
- Interactive client sessions: the probes run `-p`.
