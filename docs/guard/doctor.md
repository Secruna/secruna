# Troubleshooting with `doctor`

`secruna guard status` reads local state. `secruna guard doctor` also tests each installation by running the hook
the way the client would.

```text
secruna guard doctor
secruna guard doctor --client claude-code
```

For each installation, `doctor` checks:

1. the Guard binary that the registrations call exists and answers;
2. every expected hook registration is present in the client's own settings file, with the fail-closed option in
   enforce mode where the client has one;
3. the client version is at least the minimum of the [capability matrix](capabilities.md);
4. no managed setting of the client discards or locks out Guard's registrations;
5. the effective policy compiles and its tests pass;
6. a round trip: it runs the exact command line from the client's settings file with a synthetic call and checks
   the answer;
7. the failure path: the same with an injected hook failure, which must block in enforce mode where the client can
   fail closed;
8. the event log verifies ([The event log](event-log.md));
9. every registration carries `--home` with Guard's state directory;
10. the hook's maintenance runs: the check for changed registrations every ten minutes and the daily log retention.
    This check only warns.
11. on an enrolled device only, the connection to Control: whether it answers, whether it accepts a signed request
    of this device, and whether the two clocks differ by at most 30 seconds.

It prints one line per check with `ok`, `warn` or `fail` and, for each line that is not `ok`, the remedy. It exits 1
when a check fails.

## Common findings

| Finding | Meaning and remedy |
|---|---|
| `registration` fail, "no readable install" | Guard is not installed; run `secruna guard apply` |
| `policy` fail | The policy does not compile or a test fails; run `secruna guard validate` |
| `log` fail, "chain broken at seq 1: no_records" | No call has gone through the hook yet; start a client session and run one tool call |
| `maintenance` warn | Another process holds the maintenance lock, or hooks made decisions for ten minutes or more after maintenance was due. End any stuck `secruna` process, make one tool call in a client, then run `doctor` again |
| Gap `fail_open_on_hook_failure` or `hook_failure_does_not_block` | The client runs the call when the hook fails; see the [capability matrix](capabilities.md) |
| Gap `below_minimum_version` | Upgrade the client to the minimum version |
| Gap `untested_version` | The client version is newer than the highest version tested by the compatibility job ([Client compatibility](../compatibility.md)) |
