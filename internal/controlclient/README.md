# `internal/controlclient`

Enrolment, request signing, sync, bundle and membership fetch and verification, approvals long-poll.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Control beta (CB) |
| May import (besides the standard library and approved libraries) | `pkg/sign`, `pkg/event`, `internal/platform/keychain` |
| Imported by | `internal/guard/hook`, `internal/cli` |
| Design | Design notes (private): guard-runtime §14, overview §7 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../docs/dependency-rules.md)) |
| Status | Signing transport and wire projections; endpoint business logic belongs to later tasks |

Implementation: `client.go`, `sig.go`, `state.go`, `wire.go` and generated `wire.gen.go`.
Tests: `sig_test.go`, `wire_test.go`, `client_test.go`; server-side conformance tests live in the private repository.

Generate wire structs with `python3 internal/controlclient/generate.py` from the repository root.
The generator uses the event, batch and device-state schemas in `docs/schemas`.
Callers supply the clock, key loader, enrolment home, redacted records, and persistent
idempotency keys. Login, redaction/path rechecks, sync scheduling, response bundle verification,
and approval decision logic are outside this transport.
