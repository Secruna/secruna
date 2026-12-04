# `internal/guard/compile`

Policy to client-native configuration, and compatibility aliases for the compiled policy cache in `runtimecache/`.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Guard v0.1 (G1) |
| May import (besides the standard library and approved libraries) | `pkg/policy`, `internal/guard/adapters`, `runtimecache`, Scan discovery/model/parse for native MCP configuration |
| Imported by | `internal/guard/apply`, `internal/cli` |
| Design | Design notes (private): policy-language Part B |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | Native Claude settings and MCP configuration generation; runtime cache implementation and tests live in `runtimecache/` |
