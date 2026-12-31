# The event log

The hook appends one record per decision, and records for errors, pauses and other Guard events, to daily files
under `~/.secruna/events/`. Each record carries a sequence number and the hash of the previous record, so that a
changed, inserted or removed record breaks the chain. Values that look like secrets are redacted before a record
is written: the record names the kind of secret and where it was found, not its value.

## Reading the log

```text
secruna guard log
secruna guard log --since 2h --decision ask,blocked
secruna guard log --rule user/installs-ask --client claude-code --json
secruna guard log --enforced false
secruna guard log --follow
```

| Flag | Meaning |
|---|---|
| `--since`, `--until` | The period, from `--since` up to but not including `--until`; a duration back from now such as `2h` or `7d` (a day is 24 hours), a date (its start, UTC) or an RFC 3339 time |
| `--decision` | Only these decisions: `auto`, `ask`, `blocked` |
| `--rule`, `--client` | Only records decided by this rule, or from this client |
| `--enforced` | `true` or `false`; in observe mode `ask` and `blocked` decisions are recorded with `enforced: false`, `auto` decisions with `enforced: true` |
| `--json` | One JSON object per line |
| `--follow` | Print new records as they are written. It does not verify the chain; when the log becomes shorter meanwhile, it says so and exits 1 at the end |

A line that is not a readable record is counted on standard error, and the exit code is then 1.

## Summarising a period

```text
secruna guard report
secruna guard report --since 14d --format md
```

`secruna guard report` summarises the same records for a period ([Quick start](quickstart.md), step 6). `--since`
and `--until` work as above; the default is the last seven days. The heading names the current policy when the last
decision of the period was made under it, and otherwise shows the first 12 digits of the hash of the policy that
made it. "Never fired" compares the log with the rules of the current policy for the repository you are in, built-in
rules (`builtin/…`) included.

## Records that wait

One process at a time appends to the log. When a hook does not get the lock in time, it saves its record as a file
in `~/.secruna/events/pending`, and the next process that takes the lock appends it. Until then, `guard log`,
`guard log --verify`, `guard report` and `secruna sync` do not see the record. Appended records follow each other in
the order in which they entered the log, so a record that waited can have an earlier time than the one before it.

A file there that holds no valid record is kept under a name that ends in `.invalid`, and the log gets a
`guard.error` record with the code `log.pending_invalid`.

## Verifying the chain

```text
secruna guard log --verify
```

`--verify` reads every record in order, checks each sequence number and previous hash, recomputes each hash, and
compares the last record with the recorded head of the log. It prints `chain intact · <n> records · head <hash>`
and exits 0, or names the first failing sequence number and the reason and exits 1. A log with no records does not
verify.

The log is tamper-evident, not proof against a person who can write to `~/.secruna`: such a person can remove the
newest records unnoticed until the next upload to Control ([What Guard cannot do](limits.md), item 5).
