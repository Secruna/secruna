# `internal/managed`

Reads the administrator-owned managed configuration (Linux `/etc/secruna/managed.json`, macOS
`/Library/Application Support/Secruna/managed.json`, Windows `HKLM\SOFTWARE\Policies\Secruna\CLI`) with ownership
checks, for `secruna login --managed`, `secruna logout`, `secruna config` and `guard doctor`.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Control v1 (C1) |
| May import (besides the standard library and approved libraries) | nothing of this module |
| Imported by | `internal/cli` |
| Design | Design notes (private): guard-runtime §14.9 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../docs/dependency-rules.md)); never imported by the Guard hook |
| Status | Partial: JSON file sources and the Windows policy key; the macOS configuration profile (property list) is not read |
