# `internal/guard/state`

Files under `$SECRUNA_HOME` (manifest, trust, pause, exceptions).

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Guard v0.1 (G1) |
| May import (besides the standard library and approved libraries) | `internal/platform/*` |
| Imported by | Guard packages |
| Design | Design notes (private): guard-runtime §12, §18, conventions §7 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | **Trust store.** `state/trust.json` (`secruna.trust/v1`, §12.1): hash binding, re-trust, revoke, pruning, `guard.untrusted` once per new hash. Manifest, pause and exceptions are not implemented yet |
