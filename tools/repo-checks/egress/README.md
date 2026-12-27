# Egress gate

Implements scan-engine.md §13.6 and ADR 0026 item 7. Its non-test files import
the standard library only; its tests import `internal/cli`, `go-cmp` and
`go.yaml.in/yaml/v3` and `internal/controlclient`, and the `egressleak` fixture imports `internal/cli`.
This is a repository gate, not a shipped component.

Build `cmd/secruna` and `tools/repo-checks`, then run
`repo-checks egress -binary /absolute/path/to/secruna -privacy PRIVACY.md`.
Linux, `unshare`, `ip` and `strace` are required; unavailable tracing fails.
When invoked as root (including CI's `sudo`), the driver uses `unshare --net`
without a new user namespace, retaining access through runner-owned checkout
ancestors. Other users also require `--map-root-user`.
CI makes `.cache/bin` runner-owned mode `0750` before the suite, exercising
the private-ancestor traversal that failed with root in a new user namespace.
The driver enters a new network namespace, enables only loopback, and traces
help discovery and each documented command. Unknown commands or scan flags
require an explicit test case. The document supplies the command and host lists.
Help discovery reads every command section, cobra group headings included, and
the flags of their definition lines. Hidden commands do not appear in help: the
row "every other invocation" is required and its cases trace a usage error, an
unknown flag, cobra's hidden `__complete` command, `guard hook`, which
`cmd/secruna` dispatches before the command tree, and the commands `status`,
`config` and `guard approve`. Nothing discovers a hidden command or flag: one
that is added needs its case added by hand.

The trace records `connect`, `sendto`, `sendmsg` and `sendmmsg`, and refuses
`io_uring_setup`, because operations on a ring are not visible to `strace`. A
name that is answered from a local file such as `/etc/hosts` opens no connection
and is not reported. Each traced command runs in a session of its own and has
40 seconds; at the limit its whole process group is killed and the run fails. A
process that starts another session is not in that group.

Guard: the `secruna guard` commands other than the hook run with `HTTPS_PROXY` set to
the recording proxy and an approver-routed policy in the fixture home; a recorded
host fails, since their rows list none. Every row of the component `secruna` is
traced, whether help lists its command or not.
The cases of `trust`, `pause`, `except add` and `except remove` require their
command-specific refusal of a caller without a terminal. `except` requires its
own usage text; `except list` requires exit 0 and the empty-store message. The row `secruna guard hook` is required:
the driver traces `guard hook --client C --event E --home H` once per payload of
`testdata/fixtures/hook-payloads/<client>/<event>/*.json` (at least 180) and per
template under `policies/` (refused if it names approvers). Exit 0 or 2 is
accepted; a home without a compiled cache afterwards fails. The `hookleak`
fixture (tag `hookleak`, imports `internal/guard/hook`) queries 192.0.2.53
only from a hook called with `--client`; CI requires the failure to name
`secruna guard hook --client` and that address. `-verify-log` requires one
`hook:` line per payload and policy, the `hook corpus:` summary and one
`hook approver route` line: a separate call whose Ask a rule routes to approvers,
on a device that is not enrolled, must end in a local grant request.
`TestR4NetHTTPReachableFromTheHookFailsTheStructureCheck` is the static half:
`net/http` added to the package the hook reaches deepest fails rule R4 of the
structure check on a copy of the packages the hook reaches. R4 judges packages;
`TestOnlyTheApproverRouteReachesTheApprovalsClient` lists the functions that may
name the approvals client and fails on any other one. It matches identifiers and
does not follow data flow. The separate `ci / offline` job runs
`go test ./internal/guard/... ./pkg/...` in a namespace with no interface up.

Control destinations: the driver also reads the table under "Control destinations
of an enrolled device" (`parseControlDestinations`). A missing or empty table, a
malformed row, a row without a `METHOD /path` request and a host or URL anywhere in
the table are refused, so a destination other than the configured Control origin
cannot be declared there. Each command of the table needs a host-table row that
lists no host and, except for the hook, a scripted case with its flags
(`coverControl`). The traced run uses a device that is not enrolled.
`TestEnrolledDeviceRequests` runs the device client of the three commands of the
table in process on an injected transport and requires exactly the requests, the
headers and the approval fields that PRIVACY.md lists. It does not run the
commands; the CI job `egress-enrolled` traces the connections of an enrolled
`scan` and of two `guard hook` calls, one decided locally (none) and one routed to
approvers (the Control origin, where nothing answers). No traced run covers an
answered approval, the sync that a hook call starts, or `guard doctor` on such a device.

The local proxy records CONNECT authorities and returns 502 without forwarding.
It keeps the first 32; one more fails the run. This exercises feed update's
initial destination and refusal path offline; it does not exercise TLS,
redirects or a successful installation, and this gate does not cover them.
`TestUpdateFollowsTheAllowedRedirects` and `TestUpdateRefusesAnUnlistedRedirect`
of `internal/scan/feed` do, in process, without a trace.
The trace rejects bypasses of the proxy as well as DNS.
The suite covers CLI invocations on synthetic fixtures, not every input or flag
combination. The scanned repository gives one finding, SCN-502, which the cases
of each output format, `--baseline` and `--compare` must report; no other rule
finds anything in it. The scripted client of `mcp serve` calls `scan_path`, then
`list_findings` with the returned `scan_id`, then `explain_rule`; a refused or
missing tool call fails the case.

CI repeats the complete suite inside another empty network namespace. Its
`egressleak` fixture runs the real CLI but first looks up
`egress-control.example.com` on scan, with a resolver that dials the fixed
documentation address 192.0.2.53. This fixture is outside the release package.
CI requires failure naming scan and that address, then removes a privacy row
and requires the documentation failure. Last, it runs the inner worker
(`-inside`) on the runner's host network and requires the refusal "namespace
must contain only active loopback", so that losing the namespace check fails.

Both successful CI runs pass their captured logs to
`repo-checks egress -privacy PRIVACY.md -verify-log FILE`. This portable check
requires the exact zero-connection line for every scripted invocation and a
nonempty feed recording containing only documented hosts. Scripted trace lines
start with `case:` to distinguish them from help discovery. Help-only logs and
missing feed recordings are negative controls in `TestEgressTranscript`.
`TestRealHelpDiscovery` walks the real CLI help without tracing;
`TestFeedDriver` injects trace execution and proxy transport without sockets.
`TestTraceTeardown` cancels a stand-in tracer and requires that its child is gone;
`TestProxyRecorder` exceeds the proxy's record without sockets.
These portable tests do not supply Linux runtime evidence.

For a local run while Actions are unavailable, an authorized Linux operator can
run `sh tools/repo-checks/egress/run-linux.sh` from the repository root. Prepare
the pinned toolchain and module cache first; the script installs no tools.
It requires `sudo`, `unshare`, `ip` and `strace`, builds the driver, the CLI and
the leak fixtures, and runs the same six checks as CI, then a child-execution
control that CI does not run yet. Logs are left in `.cache/egress.log`,
`.cache/egress-offline.log`, `.cache/leak.log`, `.cache/hookleak.log`, `.cache/missing.log`,
`.cache/host.log` and `.cache/execleak.log`.
`TestEgressLocalRunner` checks parity with the CI command blocks and detects
removed checks. Passing that portable test does not establish a Linux result;
retain the actual script output, exit status and logs for runtime evidence.
`make check` does not run this gate: no Makefile target starts the script. The
header of `ci.yml` lists every job that runs no Makefile target, and
`TestJobsOutsideMake` fails when that list and the jobs differ.

Login, refresh and logout have explicit real-binary cases asserting the noninteractive caller refusal.
`TestControlRequestRecording` additionally executes the real Control client with a socket-free recording
transport: enrolment/refresh start and poll, signed approval cancellation and signed logout state. It asserts
request field sets, absence of the private key and nonempty endpoint coverage. `TestControlDestinationBoundary`
refuses an undocumented origin, a different port, HTTP, lookalike hosts and a removed privacy row. The symbolic
`configured Control origin` cell is accepted only for login/logout and is bound to the fixture's exact HTTPS
origin in the recording test. It is not a wildcard for observed traffic. Interactive CLI success, browser
traffic, OS-keychain operations and scheduled sync are not covered by this egress gate.
