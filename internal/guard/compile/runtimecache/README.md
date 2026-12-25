# `internal/guard/compile/runtimecache`

Local policy inputs, effective policy compilation and the compiled policy cache, extracted from `compile` so that
the hook runtime does not import native-configuration discovery.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Guard v0.1 (G1) |
| May import (besides the standard library and approved libraries) | `pkg/policy`, `pkg/policy/gen`, `pkg/policy/bundle`, `pkg/sign`, `pkg/action`, `pkg/schema`, `internal/platform/fslock` |
| Imported by | `internal/guard/hook`, `internal/guard/compile` (compatibility aliases) |
| Design | Design notes (private): guard-runtime §2.3, policy-language C.6 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../../docs/dependency-rules.md)) |
| Status | Sync supplies the selected stage after envelope verification. `Precompile` records bundle and membership payload digests in `index.json` and stages the selected documents in a file named by its checksum (`held-<sha256>.json`), so that replacing the index is the one step that switches stages and an interrupted sync leaves the previous stage usable. It compiles the contexts in `last_good`. `Lookup` uses the recorded digests on a hit and checks the staged documents on a miss; unstaged bundles and missing or corrupt staged documents on a cache miss yield no policy. Lookup records a digest of each context root, never the root (a working directory may hold a secret-shaped part); sync reads the repository policy of the trusted root with that digest. Legacy entries missing a root digest are refreshed on the next hook call. Signature verification and policy-age handling belong to the caller |
