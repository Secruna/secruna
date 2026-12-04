# `pkg/chain`

Hash-chain construction and verification (local event log, audit export), detached members, tombstones.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Guard v0.1 (G1) |
| May import (besides the standard library and approved libraries) | `pkg/canon` |
| Imported by | `pkg/event`, `internal/guard/eventlog`, `internal/cli`, `ee` |
| Design | Design notes (private): conventions §4.1, ADR 0005 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../docs/dependency-rules.md)) |
| Status | Construction and streaming verification, excluded and detached members, pruned prefixes. Files, locks and rotation come with part G1B; checkpoints with Control |
