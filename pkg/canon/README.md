# `pkg/canon`

RFC 8785 canonical JSON.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | — |
| Imported by | `pkg/chain`, `pkg/sign`, `pkg/mcpid`, `pkg/action`, `ee` |
| Design | Design notes (private): conventions §4, tech-stack §3.1 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../docs/dependency-rules.md)) |
| Status | **Implemented (prototype).** `Transform` and `Marshal` produce RFC 8785 bytes; tested against the vectors in `testdata/conformance/canon/vectors.jsonl` |

The first task that implements this package deletes `placeholder.go` and `placeholder_test.go`, keeps `doc.go`,
and replaces the status row.
