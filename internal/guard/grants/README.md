# `internal/guard/grants`

Local single-use grants.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Guard v0.1 (G1) |
| May import (besides the standard library and approved libraries) | `internal/guard/state` |
| Imported by | `internal/guard/hook`, `internal/cli` |
| Design | Design notes (private): guard-runtime §12 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | **Prototype**: pending decisions, grants, consumption by rename, expiry, pruning. Exceptions are in `internal/guard/state` and `secruna guard except` |
