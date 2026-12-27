# `internal/scan/model`

Responsibility (tech-stack §3.1): the types of the normalised configuration model; no parsing, no I/O.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 (tech-stack §3.1, ADR 0010) |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | — |
| Imported by | `internal/scan/parse`, `internal/scan/rules`, `internal/scan/engine`, `internal/scan/report` (granted by tech-stack §3.1). Not granted by the design, recorded here until it is decided: `internal/scan/introspect`, `internal/guard/compile/mcpdiscover` |
| Design | Design notes (private): scan-engine §3 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)); R12 (design notes, private) applies to this directory |
| Status | Implemented: values with `Unknown` and source locations, nodes, the index of nodes by kind, JSON-pointer resolution and the secret probe ([`doc.go`](doc.go)). It imports `pkg/secrets`, which the row of tech-stack §3.1 does not list; one of the two is still to be aligned with the other |
