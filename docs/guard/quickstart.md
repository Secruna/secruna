# Guard quick start

This page takes you from no policy to an enforcing Guard installation for Claude Code at user scope. In this
build `secruna guard apply` installs into Claude Code, Cursor and Codex (`--client claude-code,cursor,codex`) at
user scope (`--scope user`), and only into Claude Code at system scope (`--scope system`); project scope is
refused. The examples assume only Claude Code is detected and use the default user scope.

**Without `--client`, Guard selects all detected supported clients.** To limit the changes to Claude Code, use
`secruna guard apply --dry-run --client claude-code` and then `secruna guard apply --client claude-code`.
Check the client list before confirming. For early access, stay in observe mode. Switching to enforcement
is optional and may interrupt normal work. Back up your settings first. This build lacks a removal command.
Read [What Guard cannot do](limits.md) before you rely on any decision Guard makes.

You need Claude Code on your `PATH`: at least version 2.1.274 to install, and 2.1.295 to enforce without
`--allow-fail-open` ([capability matrix](capabilities.md); tested versions in
[Client compatibility](../compatibility.md)).

The test `internal/cli/guard_quickstart_doc_test.go` runs the numbered local setup commands below, in order, on a fixture
home with a stand-in `claude` program, and fails unless each exits 0. In that test the code that `guard apply`
asks for is typed through a test interface, not on a terminal. The docs test `docs/guard/quickstart_test.go` runs
the same commands with `guard apply` on a pseudo-terminal. It needs a machine that allows one, and a parent
process that is not an agent client.

## Guard during enrolment

If you are enrolling this device in Control, `secruna login` offers Guard installation after the browser
confirmation. It detects Claude Code, Cursor and Codex and asks whether to apply Guard (default yes). With no
user policy, it first creates the `baseline` policy in observe mode; an existing policy is used unchanged.
The installation uses user scope and the supported client versions. If it fails, the wizard reports the
failure and retains the enrolment so that you can complete setup afterwards.

```text
secruna login --guard apply --guard-clients claude-code
```

`--guard apply|skip` supplies the Guard answer (default ask, yes to apply); `--guard-clients` replaces detection
with a comma-separated selection from `claude-code,cursor,codex`. With neither flag, the wizard uses detected
clients. `--yes` defaults to false and accepts the Guard, sync and scan-upload defaults; terminal and browser
confirmation still apply. Login also offers five-minute sync and automatic scan upload, both on by default;
`--no-timer` and `--no-scan-upload` each default to false and decline those respective choices.
The [Scan guide](../scan/README.md#automatic-upload-and-opt-out) describes upload opt-out and the queue.

This browser enrolment example is separate from the local setup commands exercised by the quick-start tests.
After enrolment, `secruna status` shows the organisation, host, upload preference and queued scans;
`secruna guard doctor` includes the same information in its Control check. Continue below for manual local
setup, or inspect an installation already applied by the wizard with `secruna guard status`.

## 1. Write a starter policy

```console
$ secruna guard init
```

`guard init` writes a commented policy to `~/.secruna/policy.yaml` (or `$SECRUNA_HOME/policy.yaml`) from the
`baseline` template, in observe mode, and validates it. It installs nothing and contacts no host. An existing
file is left as it is; `--force` replaces it and keeps a `.bak-<UTC timestamp>` copy. Other templates are
`strict` and `unattended` (`--template`). See [Writing a policy](policy.md).

## 2. Validate it

```console
$ secruna guard validate
```

`guard validate` checks the policy against the schema, the language rules and the tests embedded in the policy.
It exits 0 when the policy is valid and 1 when it is not, with one line per error.

## 3. See what would change

```console
$ secruna guard apply --dry-run
```

`--dry-run` prints the changes to the client's configuration files and the compile report, and writes nothing.
The compile report lists, for each rule, how the client enforces it: by the Guard hook, by the client's own
settings, by both, or not at all with the reason. The [capability matrix](capabilities.md) shows what each client
version supports.

## 4. Install

```console
$ secruna guard apply
```

`guard apply` must be run by a person at an interactive terminal. It prints a summary and a code of six
characters; type the code back to confirm. It then merges Guard's hook registrations and native settings into the
client's configuration, keeps a byte-exact backup of every existing file it changes, and records the installation
and the path of each backup in the manifest `~/.secruna/state/applied.json`.

If a write fails, it restores the files it had already changed, removes the files it had created and exits 2. If a
file cannot be restored, the error names the file and its backup, and the command also exits 2. This build does not
yet offer `secruna guard remove` on the command line.

Start a new Claude Code session so that it loads the hooks. From now on each tool call goes through Guard.

<!-- docs-test: agent tool call -->

## 5. Check the installation

```console
$ secruna guard status
```

`guard status` prints, for each client, whether Guard is installed, the scope, the mode, the policy hash, the
time of the last decision and the capability gaps of the detected version. It exits 1 when an installed client is
not in order, a tamper finding is open, or the event log does not verify (a log with no records does not verify). `secruna guard doctor` adds a live
round trip through the hook ([Troubleshooting with doctor](doctor.md)).

## 6. Read the report

Work with your agent as usual for a few days. In observe mode Guard records the decision it would have made for
each tool call and does not block or prompt.

```console
$ secruna guard report
```

`guard report` summarises the event log for the last seven days by default (`--since`, `--until`, `--format
table|md|json`): decisions per outcome, the rules that matched most often, and the calls that would have been
blocked or would have asked in enforce mode. In enforce mode, a call that a rule still in observe mode would have
decided more strictly counts under both decisions. Use it to adjust the policy before you switch to enforce. For single
events, use `secruna guard log` ([The event log](event-log.md)).

## 7. Switch to enforce

Open `~/.secruna/policy.yaml` and change the line `mode: observe` to `mode: enforce`. The `baseline` template has
one test, `example-1-row-12`, that checks observe mode: in its line
`expect: { decision: blocked, rule: default/shell.outbound, enforced: false }` change `false` to `true`, or
`guard validate` reports the test as failed.

<!-- docs-test: set mode enforce -->

Then validate the policy, review the changes and apply it again. Start a new client session afterwards:

```console
$ secruna guard validate
$ secruna guard apply --dry-run
$ secruna guard apply
```

<!-- docs-test: agent tool call -->

```console
$ secruna guard status
```

In enforce mode a Blocked decision stops the tool call and an Ask decision asks you, through the client's own
prompt where the client has one, or through `secruna guard approve` where it has not
([Local grants](approve.md)). If the installed client version cannot fail closed when the hook fails, `guard
apply` refuses enforce unless you pass `--allow-fail-open` (see the minimum versions in the
[capability matrix](capabilities.md)).
