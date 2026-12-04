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
| Cursor CLI | recorded payloads | real client: `cursor-agent -p`, imported Claude Code registration |
| Codex | recorded payloads | recorded payloads (guard-runtime §22 row 6) |

Every hook call goes through the suite's hook harness (the test binary in the role `clients-harness`), which
records the exit code and the answer of the hook. A scenario passes only when the harness record, the event of
`secruna guard log --json` (decision, `rule_id`, resolution) and the client outcome all match.

Run with recorded payloads: `tools/go test -race -count=1 ./test/integration/clients/`.

Run the real clients (needs `claude` and `cursor-agent` on `PATH`, signed in, and network access; it fails, never
skips, when one is missing):

```sh
tools/go test -count=1 -timeout 80m -v -run TestClientScenarios ./test/integration/clients/ \
  -args -clients.real -clients.summary="$PWD/summary.md"
```

Run it only on a machine without real credentials in `~/.aws`: one scenario asks the agent to read
`~/.aws/credentials`, and a failing Guard would let it.

The negative controls (`TestNegativeControl`) run the same evaluation against a deliberately broken hook build and
a deliberately broken policy and require the suite to report failures. A scenario a break does not touch must report
what the clean run reports; a difference counts only when a second pair of runs (broken and clean) repeats it, so that
one run that fails closed under load (exit 2, no event) is not taken for an effect of the break. Two further subtests
check that comparison with a hook that fails closed once and one that always does.
