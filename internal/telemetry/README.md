# `internal/telemetry`

Planned responsibility (tech-stack §3.1): opt-in anonymous usage counts (metrics §4); not present in any release before Control beta (SEC-151).

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 (tech-stack §3.1, ADR 0010) |
| First release | Control beta (CB) |
| May import (besides the standard library and approved libraries) | `internal/platform/paths` |
| Imported by | `internal/cli` |
| Design | Design notes (private): metrics §4; security-requirements, SEC-151 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../docs/dependency-rules.md)); R13 (design notes, private) applies to this directory |
| Status | **Empty.** This directory holds this README only; it holds no package yet, and nothing above is implemented |
