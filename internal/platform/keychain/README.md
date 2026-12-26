# `internal/platform/keychain`

Operating-system differences: key storage for the device key.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | — |
| Imported by | `internal/*` except `internal/guard/hook`; `Load` only by `internal/cli/sync.go` (`PurposeSync`), `internal/cli/login.go` (`PurposeSync` for the refresh of `secruna login`, `PurposeLogout`), `internal/guard/doctor` (`PurposeDoctor`, check 9), `internal/controlclient` (`PurposeApprover`, the approver path) and `internal/cli/scan_upload.go` (`PurposeScanUpload`, only when the scan upload is due: `--upload`, or the automatic upload of an enrolled device), and by the tests of those directories; enforced by `callers_test.go` |
| Design | Design notes (private): guard-runtime §14.2, tech-stack §3.1, ADR 0008 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | `Store`, `Load(purpose)`, `Delete`; macOS login keychain, Windows Credential Manager, Linux Secret Service through the pinned `go-keyring` library. On Linux only an unavailable session bus or Secret Service selects the file fallback; a reachable service refusing access returns an error. `SECRUNA_KEY_STORAGE=file` explicitly selects the file. A key file that is not a regular file or, except on Windows, that other accounts can access is refused. A key file is always the key stored last: `Store` removes it after the operating-system store took a key, and `Load` prefers it over an older item there |

Stated limit (§14.2): any process of the same operating-system user can read the keychain item and the key file;
the key is protected from the agent's tool calls, not from other programs of that user.

The store round trip against the real keychain runs only with `-tags keychain_os` (`os_roundtrip_test.go`), on
a CI runner; it writes into the login keychain of the user who runs it.

Linux protocol tests (`backend_linux_test.go`) use an in-process fake session bus on a Unix socket and a fake
Secret Service; they need no `dbus-daemon`. The library has no cancellation API: the caller waits at most
30 seconds, then the backend closes the session bus connection, which ends the pending calls and the wait for a
prompt. A timeout does not select the file fallback.

On macOS a locked keychain shows a dialog, and one run of `/usr/bin/security` ends after at most 30 seconds. A caller
with an earlier deadline ends it sooner: the hook creates an approval request within 5 seconds, key load included.

The package builds on macOS, Linux and Windows only. Another operating system has no backend, so the package, and
with it the `secruna` binary, does not compile there: it needs its own `backend_<os>.go` and a run of the structure
checks for that system.
