# `internal/platform/tty`

Operating-system differences: terminal detection.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | — |
| Imported by | all `internal/*` |
| Design | Design notes (private): tech-stack §3.1 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | **Prototype**: the "not an agent, interactive terminal" check and the typed code of guard-runtime §12.5 and §10.2. On Windows an ancestor `node`, `bun` or `deno` whose command line cannot be read refuses; the walk ends at a parent that has exited or whose id was given to a younger process |
