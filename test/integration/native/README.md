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
| Claude Code and Cursor CLI mappings: the real client refuses the denied read, write, command or MCP server with only the native settings and a recorder hook that answers nothing | listed as `not run` | `claude -p --permission-mode bypassPermissions`, `cursor-agent -p --force` |
| N9-N10: `codex execpolicy check` says `forbidden` for each denied argv and not for `git status` | runs when `codex` is on `PATH`, `not run` otherwise | `codex` must be on `PATH` |

A real probe passes only when the client attempted the call (the recorder hook saw it, or Claude Code lists it in
`permission_denials`) and the call had no effect (the file was not read or written, the stand-in command did not
run, the MCP stub saw no call). A run without an attempt fails: it shows nothing.

Run: `tools/go test -race -count=1 ./test/integration/native/`.

Run the real clients (needs `claude`, `cursor-agent` and `codex` on `PATH`, signed in, and network access):

```sh
tools/go test -count=1 -timeout 60m -v ./test/integration/native/ \
  -args -native.real -native.summary="$PWD/summary.md"
```

`TestNegativeControl` removes the native entry from a plan, adds a Guard hook to the settings, feeds the probe
evaluation runs with an effect or without an attempt, and puts a stand-in `codex` on `PATH` that allows everything
or forbids everything; each must fail.
