# `internal/platform/keychain`

Operating-system differences: key storage for the device key.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | — |
| Imported by | `internal/*` except `internal/guard/hook`; `Load` only by `internal/cli/sync.go` (`PurposeSync`), `internal/cli/login.go` (`PurposeSync` for the refresh of `secruna login`, `PurposeLogout`), `internal/guard/doctor` (`PurposeDoctor`, check 9) and `internal/controlclient` (`PurposeApprover`, the approver path), and by the tests of those directories; enforced by `callers_test.go` |
| Design | Design notes (private): guard-runtime §14.2, tech-stack §3.1, ADR 0008 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | Implemented: `Store`, `Load(purpose)`, `Delete`; macOS login keychain (`/usr/bin/security`), Windows Credential Manager, file fallback `$SECRUNA_HOME/control/device.key`. Standard library only: `zalando/go-keyring` is not in `go.mod` yet. Linux Secret Service is not implemented: Linux uses the file |

Stated limit (§14.2): any process of the same operating-system user can read the keychain item and the key file;
the key is protected from the agent's tool calls, not from other programs of that user.

The store round trip against the real keychain runs only with `-tags keychain_os` (`os_roundtrip_test.go`), on
a CI runner; it writes into the login keychain of the user who runs it.
