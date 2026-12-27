# `internal/controlclient`

Enrolment, request signing, sync, bundle and membership fetch and verification, approvals long-poll.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Control beta (CB) |
| May import (besides the standard library and approved libraries) | `pkg/sign`, `pkg/event`, `pkg/schema`, `pkg/secrets`, `pkg/policy`, `pkg/policy/bundle`, `internal/guard/eventlog`, `internal/platform/keychain`, `internal/platform/fslock` |
| Imported by | `internal/cli` (the hook declares the approvals types it consumes and does not import this package) |
| Design | Design notes (private): guard-runtime §14, overview §7 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../docs/dependency-rules.md)) |
| Status | Signing transport, wire projections, and `Sync`: membership and bundle, event upload and the device-state report; `DryRun`, the requests of the next sync without sending them (`secruna sync --dry-run --show`); `Probe`, the network part of `guard doctor` check 9 (§13.2); `Approvals`, the approver route of an Ask (§14.6, §4.4 steps 3.2 to 3.7: stored request, create with its Idempotency-Key, hold, consume). |

Implementation: `client.go`, `sig.go`, `state.go`, `wire.go`, `sync.go`, `upload.go`, `approvals.go` and generated `wire.gen.go`.
`device.go` restricts `SECRUNA_HOME` to the current user on Windows before it writes the enrolment record
(`acl_windows.go`: a protected access list with one inherited entry; `device_windows_test.go` checks it with `icacls`).
Tests: `sig_test.go`, `wire_test.go`, `client_test.go`, `sync_fetch_test.go` (a fake Control serving the shared
vectors of `testdata/conformance/bundle-verify.jsonl`), `sync_test.go` (event upload and state report against a
fake Control and a fake clock), `approvals_test.go` (every branch of the approver route against a fake Control with latency and faults, also through the hook's resolver); server-side conformance tests live in the private repository.
Only `approvals_test.go` imports `internal/guard/hook` (its approver port and resolver) and `pkg/action` (the
fingerprint of a normalised action); the package itself does not, and the import-graph rules allow both edges.

The upload reads the records after `uploaded_through_seq` from the daily files (the log is the queue). Records
more than 7 days old, and the oldest beyond 52,428,800 bytes, leave the queue unsent and one `guard.sync.gap`
record describes them; the batch declares every skipped range in `gaps`. Each record is checked again before it
is sent: it must project to the closed wire shape without `local`, be at `minimal` or `standard` detail within
the membership's `max_upload_detail`, and hold no secret of the current pattern set; otherwise it is listed in
`skipped`. Batches hold at most 500 records or 1 MiB, carry an `Idempotency-Key` reused when the same batch is
sent again, halve on `413`, and number at most 40 per run; the cursor moves only on `200`. The device-state
report is sent when its digest changed or 15 minutes passed, with the session modes of the last 24 hours.

A `200` that does not acknowledge the whole batch is a failure (`sync.events_response`): the cursor stays and the
next run sends the batch again under its key. So is a `413` to a batch of one record (`sync.http_413`). The answer
to a state report must say whether the device is revoked (`sync.state_response` otherwise); `revoked: true` stops
the device as `403 device.revoked` does. Its `outdated` and `min_guard_version` are not used: the minimum in force
is the one of the signed membership.

When the answer says `chain_status: discontinuity_recorded` to a batch that continues the acknowledged position
and is not broken itself, the server lost records that it had acknowledged: it was restored from a backup. The
same run then moves the cursor back and sends the records of the last 7 days (at most 52,428,800 bytes) again;
the server counts those it still holds as duplicates. `resent_through_seq` in `state/sync.json` keeps the end of
that range, so it is sent a second time only once. A loss that no new record follows is not noticed.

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

The approvals client checks the verified membership's minimum Guard version before contacting Control when
approval refusal below minimum is enabled. Unknown binary versions take the below-minimum path. The server's
`403 device.outdated` response uses the same refusal message. The hook invokes this client only for the
approver route; Auto and Blocked continue locally. `outdated_test.go` checks the version comparison and the
server-refusal message through the hook resolver, including unchanged local outcomes.
