# `internal/scan/versions`

Responsibility (tech-stack §3.1): client version detection (`--detect-versions`).

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 (tech-stack §3.1, ADR 0010) |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | `internal/platform/paths` |
| Imported by | `internal/scan/engine` (granted by tech-stack §3.1). Not granted by the design, recorded here until it is decided: `internal/guard/compile` (version parsing), `internal/cli` (`guard_apply.go`, `login_wizard.go`) |
| Design | Design notes (private): scan-engine §1.3 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | Implementation in `versions.go`, `exec.go`, `trust_unix.go` (owner and mode) and `trust_windows.go` with `sddl.go` (owner and DACL), the platforms of the release; security and parsing tests in `versions_test.go`, `sddl_test.go` and `parse_test.go` |
