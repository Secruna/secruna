# `internal/guard/compile`

Policy to client-native configuration, and compatibility aliases for the compiled policy cache in `runtimecache/`.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Guard v0.1 (G1) |
| May import (besides the standard library and approved libraries) | `pkg/policy`, `internal/guard/adapters` (tech-stack §3.1), and its own subpackages `runtimecache` and `mcpdiscover`. Imports the design does not grant, recorded here until it is decided: `pkg/action`, `pkg/mcpid`, `internal/guard/selfprotect`, `internal/scan/versions`, and in `mcpdiscover` the Scan packages `discover`, `model`, `parse` and `internal/platform/paths` |
| Imported by | `internal/guard/apply`, `internal/cli` |
| Design | Design notes (private): policy-language Part B |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | Native Claude settings and MCP configuration generation; runtime cache implementation and tests live in `runtimecache/` |
