# `internal/controlclient`

Enrolment, request signing, sync, bundle and membership fetch and verification, approvals long-poll.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Control beta (CB) |
| May import (besides the standard library and approved libraries) | `pkg/sign`, `pkg/event`, `pkg/policy`, `pkg/policy/bundle`, `internal/platform/keychain`, `internal/platform/fslock` |
| Imported by | `internal/guard/hook`, `internal/cli` |
| Design | Design notes (private): guard-runtime §14, overview §7 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../docs/dependency-rules.md)) |
| Status | Signing transport, wire projections, and the membership and bundle half of `secruna sync`; event upload and the device-state report belong to later work |

Implementation: `client.go`, `sig.go`, `state.go`, `wire.go`, `sync.go` and generated `wire.gen.go`.
Tests: `sig_test.go`, `wire_test.go`, `client_test.go`, `sync_fetch_test.go` (a fake Control serving the shared
vectors of `testdata/conformance/bundle-verify.jsonl`); server-side conformance tests live in the private repository.

`Sync` takes `state/sync.lock` without waiting (`ErrSyncBusy` when held) and runs under a 120-second
self-deadline. It honours the back-off of `state/sync.json`, fetches the membership (conditionally while
the held one is valid for more than an hour) and, when due, the bundle. It verifies both with
`bundle.Verify` against the pinned key set and writes them atomically to `control/`, or keeps the held
documents and logs `guard.bundle.rejected`. `ReadHeld` returns the held documents after checking their
signatures again.

Generate wire structs with `python3 internal/controlclient/generate.py` from the repository root.
The generator uses the event, batch and device-state schemas in `docs/schemas`.
Callers supply the clock, key loader, enrolment home, redacted records, and persistent
idempotency keys. Login, redaction/path rechecks, sync scheduling and approval decision logic are
outside this transport.
