# `pkg/event`

The event record `secruna.event/v1`: construction, detail levels, hashing.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Guard v0.1 (G1) |
| May import (besides the standard library and approved libraries) | `pkg/chain`, `pkg/schema`, `pkg/secrets` |
| Imported by | Guard |
| Design | Design notes (private): guard-runtime §8, ADR 0014 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../docs/dependency-rules.md)) |
| Status | Constructors for the 18 event types of §8.3, the detail levels of §8.4, redaction at R2 and sealing onto a chain. Appending to the daily files comes with part G1B |
