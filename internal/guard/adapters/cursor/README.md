# `internal/guard/adapters/cursor`

Cursor: client payload to Action, and decision to client response.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Guard v0.1 (G1) |
| May import (besides the standard library and approved libraries) | `pkg/action` |
| Imported by | `internal/guard/hook`, `compile`, `apply` |
| Design | Design notes (private): guard-runtime §4, cursor notes |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../../docs/dependency-rules.md)) |
| Status | **Prototype.** `Decode` (the allow-listed members of guard-runtime §4.2 per event; `beforeReadFile` through a streaming skim parser that never buffers `content`), `Payload.Action` (through `pkg/action.Normalise` and the Cursor rows of `clientmap.yaml`), `CallKey` (Kc of §4.2 rule 1), `Run` (the first-event rule and the deferral of rule 4), `Deferrable` and `Render` (the output table of the four permission events, always JSON). Not wired into `internal/guard/hook` yet |

The tests read `pkg/schema` for the time of the hook environment and `go.yaml.in/yaml/v3` to compare
`DefaultCofiring` with `../nativeprompt.yaml`.
