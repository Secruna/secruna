# `tools/gen/bombs`

Generator of the parser-bomb inputs that are not committed: 1,000-level JSON and TOML nesting, a 5 MiB + 1 byte
file, a 1 MiB single line, invalid UTF-8, a git index that claims 2^31 entries, an object and an array with one member
or element too many, front matter with 1,000 nested arrays, a shell command of 64 KiB + 1 byte, and an MCP
configuration with 10,000 servers (21 copies cross the model-node limit of a unit).

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | — |
| Imported by | the test `internal/scan/parse/bombs_test.go` |
| Design | Design notes (private): scan-engine §13.4, §3.2 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | Library only: `Generate(name)` returns the bytes; the bomb test writes them into a temporary unit. The expected diagnostics are in `testdata/fixtures/parse-bombs/expected.json` |
