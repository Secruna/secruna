# Exceptions and pause

## Exceptions

An exception relaxes one named rule for the calls its matcher selects, for a limited time. It is written to
`~/.secruna/exceptions.yaml` (layer `user`) and must name a rule that the higher layer marks `relaxable_by: [user]`
([Layers and trust](layers.md)).

```text
secruna guard except add --rule <layer/id> --when '<matcher>' --then <decision> --reason <text> --expires <YYYY-MM-DD>
secruna guard except list [--all]
secruna guard except remove <id>
```

- `--expires` is at most 30 days after the day the exception is granted; `--reason` is mandatory.
- An expired exception is ignored by evaluation and listed by `guard status` and `guard report`.
- `except list` shows the exceptions of every layer in force: the organisation and team policy the device holds, the
  system policy, the policy of the working directory's repository when it is trusted, and your own.
- `except list --all` adds exceptions that are expired or not yet valid (before `granted_at`), marked as ignored.
- `except add` and `except remove` ask for a typed code; without it within 60 seconds nothing changes.
- `except remove` removes a user-layer exception; exceptions from other layers are removed in their source.

An exception can also be written by hand in the `exceptions` list of a policy document; see
[`docs/examples/policy/11-user-exceptions.yaml`](../examples/policy/11-user-exceptions.yaml).

## Pause

A pause stops enforcement for a short time in interactive sessions.

```text
secruna guard pause --for 30m --reason "Migrating the build scripts"
secruna guard pause --end
```

- `--for` accepts 1 to 60 minutes; `--reason` is mandatory (1 to 200 characters).
- The command checks that a person at an interactive terminal runs it and asks for a typed code.
- While the pause lasts, interactive sessions record `ask` and `blocked` decisions with `paused: true` and
  `enforced: false`, and the call runs; decisions of `builtin` rules (self-protection, credential files) stay
  enforced. Unattended sessions ignore the pause.
- Any layer can forbid pausing with `settings.allow_pause: false`. With `settings.pause_cooldown: true`, a new pause
  is refused within 10 minutes of the end of the last one.
- `secruna guard pause` contacts no host. On an enrolled device, Control receives the pause with the next sync and then
  notifies the organisation's administrators.
