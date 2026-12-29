# Troubleshooting with `doctor`

`secruna guard status` reads local state. `secruna guard doctor` also tests each installation by running the hook
the way the client would.

```text
secruna guard doctor
secruna guard doctor --client claude-code
```

The checks, by the name that `doctor` prints:

| Check | What is checked |
|---|---|
| `policy` | The effective policy compiles and its tests pass |
| `registration_home` | Every registration carries `--home` with Guard's state directory, on macOS and Linux that directory is your own with mode 0700, and no `env` block in the client's JSON settings sets a variable that moves that directory or the client's configuration. A settings file that cannot be read fails the check |
| `binary` | The Guard binary that the registrations call exists and answers |
| `registration` | Every expected hook registration is present in the client's own settings file, with the fail-closed option in enforce mode where the client has one |
| `client_version` | The client version is at least the minimum of the [capability matrix](capabilities.md) |
| `managed` | No managed setting of the client discards or locks out Guard's registrations |
| `round_trip` | The exact command line from the client's settings file, run with a synthetic call, gives the expected answer within 150 ms |
| `failure_path` | The same with an injected hook failure, which must block in enforce mode where the client can fail closed |
| `log` | The event log verifies ([The event log](event-log.md)) |
| `maintenance` | The hook's maintenance runs: the check for changed registrations every ten minutes and the daily log retention. This check only warns |
| `control` | On an enrolled device only: Control answers and accepts a signed request of this device, and the two clocks differ by at most 30 seconds |
| `managed_config` | Only when the organisation has deployed a managed configuration: it has the required owner and permissions, and its content is valid |

`policy`, `log`, `maintenance`, `control` and `managed_config` run once, for the client `all`; the other checks run
for each installation.

It prints one line per check with `ok`, `warn` or `fail` and, for each line that is not `ok`, the remedy. It exits 1
when a check fails.

## Common findings

| Finding | Meaning and remedy |
|---|---|
| `registration` fail, "no readable install" | Guard is not installed; run `secruna guard apply` |
| `registration_home` fail, "the hook refuses the state directory" | Another user owns the state directory or has access to it, so the hook does not use it. Make it your own and run `chmod 700` on it (by default `~/.secruna`) |
| `policy` fail | The policy does not compile or a test fails; run `secruna guard validate` |
| `log` fail, "the event log has no records yet; not assessed" | No call has gone through the hook yet. Run `secruna guard apply`, or start a client session and run one tool call, then run `doctor` again |
| `managed_config` fail, `managed_config_untrusted` | The managed configuration has the wrong owner or permissions, and Guard ignores it; ask the IT department to correct it |
| `managed_config` fail, `managed_config_invalid` | The content of the managed configuration is not valid; ask the IT department to correct it |
| `maintenance` warn | Another process holds the maintenance lock, or hooks made decisions for ten minutes or more after maintenance was due. End any stuck `secruna` process, make one tool call in a client, then run `doctor` again |
| Gap `fail_open_on_hook_failure` or `hook_failure_does_not_block` | The client runs the call when the hook fails; see the [capability matrix](capabilities.md) |
| Gap `below_minimum_version` | Upgrade the client to the minimum version |
| Gap `untested_version` | The client version is newer than the highest version tested by the compatibility job ([Client compatibility](../compatibility.md)) |

The [capability matrix](capabilities.md#gap-codes) explains every gap code.
