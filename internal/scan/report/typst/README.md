# `internal/scan/report/typst`

The Typst template of the PDF assessment report. It starts no process; `internal/cli` runs the compiler.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.2 (S2) |
| May import (besides the standard library and approved libraries) | `pkg/schema` |
| Imported by | `internal/scan/report` |
| Design | Design notes (private): scan-engine §6, ADR 0016 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../../docs/dependency-rules.md)) |
| Status | **Prototype.** Template of the report outline (`main.typ`, `sections/`), embedded by `typst.go`; `internal/cli` invokes the compiler. Tests use a stand-in Typst. Real-compiler tests exist under the build tag `integration`, but have not yet been run; template compilation and PDF output remain unverified. |
