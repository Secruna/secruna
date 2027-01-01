# Secruna Guard v0.1 release notes

Guard v0.1 is part of the `secruna` binary and has the status early access. These notes state what was measured,
which requirements are met, which are not and what has not been assessed. Three points matter most:

1. On the reference machine the hook meets its latency limits (NFR-3.1) and the event log its lock limits
   (NFR-3.5). The measured build is `0.1.9-270-gfb515097` (commit `fb5150979aa3`), a development build before the release tag.
2. The replay of recorded tool calls under the `baseline` template does not meet NFR-3.4 and NFR-3.9: it blocked
   3,084 calls of normal work and asked a median of 288 times per developer-day, where
   the limits are 0 and 5. Start in observe mode.
3. No client version has a passing run of the weekly compatibility job. For this release the compatibility suites
   run with real clients on one Mac instead; Codex and the Cursor IDE are not verified against a real client.

The [Guard user guide](../guard/README.md) describes the commands, and
[What Guard cannot do](../guard/limits.md) lists the stated limits.

## What this release contains

- One YAML policy, compiled into the settings and hooks of Claude Code, Cursor and Codex at user scope, and of
  Claude Code at system scope ([capability matrix](../guard/capabilities.md)).
- The commands `secruna guard init`, `validate`, `test`, `apply`, `status`, `doctor`, `log`, `report`, `explain`,
  `except`, `pause` and `trust`, and `secruna guard approve` for local grants. See
  [Removal](#removal) for the distinction between the removal implementation and the available commands.
- Local decisions per tool call: `auto`, `ask` or `blocked`.
  <!-- claim: CLM-guard-control-down-local -->
  When Control is unreachable, the hook gives the same answer to a call that the policy decides locally as `auto` or `blocked`.

<!-- claim: CLM-guard-hook-best-effort -->
Hooks are not a security boundary on any client.

## Measurements

| Requirement | Result | Evidence |
|---|---|---|
| NFR-3.1 hook latency, reference machine | met | [`docs/claims-evidence/latency-2026-12-31.json`](../claims-evidence/latency-2026-12-31.json) |
| NFR-3.1 hook latency, CI baseline | recorded | [`bench/baseline-linux-amd64.json`](../../bench/baseline-linux-amd64.json), [`bench/README.md`](../../bench/README.md) |
| NFR-3.3 classifier safety and accuracy | met | test `TestCorpus` in `pkg/classify`, corpus [`commands.jsonl`](../../testdata/corpus/commands.jsonl) |
| NFR-3.4 replay safety | not met | [`docs/claims-evidence/replay-2027-01-01.json`](../claims-evidence/replay-2027-01-01.json) |
| NFR-3.5 lock hold time | met | [`docs/claims-evidence/latency-2026-12-31.json`](../claims-evidence/latency-2026-12-31.json) |
| NFR-3.9 Ask budget | not met | [`docs/claims-evidence/replay-2027-01-01.json`](../claims-evidence/replay-2027-01-01.json) |

### Hook latency

NFR-3.1 is met. The limits per hook process are p95 50 ms and p99 150 ms; the limit per Cursor tool call, for which
two hook processes can start, is p95 100 ms. The median per hook process is reported and has no limit, by the
maintainer's decision of 2027-01-01 (ADR 0039); an earlier median target of 20 ms was dropped, and this release
makes no claim about it. Every client and event stayed within each limit in both runs.

<!-- claim: CLM-guard-hook-latency -->
On an Apple M4, one Guard hook process of build `0.1.9-270-gfb515097` with a 200-rule policy took p50 29 to 32 ms, p95 38 to 49 ms and p99 45 to 92 ms across the clients and events of two runs.

The figures were measured on 2026-12-31 on an Apple M4 with 32 GB and macOS 15.1; an M1 was not measured. NFR-0.5
names an Apple M1 with 8 GB, which is expected to be slower. The measured binary is the development build `0.1.9-270-gfb515097`
(commit `fb5150979aa3`), not the release tag; the release binary itself was not measured. Agent build sessions were stopped during the runs, desktop applications kept running; the
mean 1-minute load average was 5.63 in run 1 and 6.22 in run 2. The file was judged again on
2027-01-01 under the new rule without a new measurement (its `reevaluation` block keeps the earlier result).

Per hook process, 500 calls per row, in milliseconds:

| Run | Client | Event | p50 | p95 | p99 | Failed closed |
|---|---|---|---:|---:|---:|---:|
| 1 | claude-code | PreToolUse | 30.2 | 45.8 | 74.4 | 80 |
| 1 | codex | PreToolUse | 29.2 | 38.8 | 74.7 | 70 |
| 1 | cursor | beforeMCPExecution | 32.2 | 39.8 | 44.7 | 95 |
| 1 | cursor | beforeReadFile | 29.1 | 38.4 | 45.2 | 45 |
| 1 | cursor | beforeShellExecution | 29.0 | 41.8 | 75.5 | 60 |
| 1 | cursor | preToolUse | 31.4 | 43.2 | 49.7 | 45 |
| 2 | claude-code | PreToolUse | 29.6 | 48.7 | 92.2 | 80 |
| 2 | codex | PreToolUse | 29.1 | 42.8 | 83.7 | 70 |
| 2 | cursor | beforeMCPExecution | 32.4 | 41.1 | 50.2 | 95 |
| 2 | cursor | beforeReadFile | 29.4 | 40.4 | 50.5 | 45 |
| 2 | cursor | beforeShellExecution | 29.8 | 46.1 | 79.7 | 60 |
| 2 | cursor | preToolUse | 32.2 | 45.9 | 57.4 | 45 |

"Failed closed" counts the calls that the hook did not answer with a decision. The benchmark corpus holds some
payloads that the hook refuses by design; the evidence does not separate them from other failures.

Per Cursor tool call, the sum of the `preToolUse` process and the process of the named event, in milliseconds:

| Run | Event | p50 | p95 | p99 |
|---|---|---:|---:|---:|
| 1 | beforeMCPExecution | 56.8 | 70.5 | 77.8 |
| 1 | beforeReadFile | 53.6 | 68.4 | 76.5 |
| 1 | beforeShellExecution | 54.7 | 76.1 | 127.3 |
| 2 | beforeMCPExecution | 57.4 | 71.8 | 85.5 |
| 2 | beforeReadFile | 54.0 | 69.6 | 76.8 |
| 2 | beforeShellExecution | 56.0 | 77.5 | 123.6 |

A separate run with step timings attributes most of the median to process start (step 0, p50
10.1 ms), writing the event log record (step 10, p50 5.8 ms) and
the policy load (step 6, p50 2.8 ms).

The CI baseline of the job `latency` is the report of a hosted `ubuntu-latest` run (see
[`bench/README.md`](../../bench/README.md)); the job fails when a later run's p95 is more than 20 % above it.

### Memory and concurrency

NFR-3.5 is met. The run wrote 16,000 records from 16 parallel workers; none was missing or duplicated
and the hash chain was intact. The limits of the lock hold time are p99 20 ms and p99.9 100 ms; the maximum
is reported and has no limit (ADR 0038).

| Measurement | Result | Limit | Within the limit |
|---|---:|---:|---|
| Peak resident memory | 38.9 MiB | below 40 MiB | yes |
| Lock hold time, p99 | 8.761 ms | 20 ms | yes |
| Lock hold time, p99.9 | 86.574 ms | 100 ms | yes |
| Lock hold time, maximum | 155.289 ms | reported only | not applicable |

Evidence: [`docs/claims-evidence/latency-2026-12-31.json`](../claims-evidence/latency-2026-12-31.json).

### Command classification

<!-- claim: CLM-guard-classifier-corpus -->
On the labelled command corpus, no command labelled `publish` or `outbound` is classified `read` or `local`, and at least 98 % of the commands outside the obfuscation set get their label.

| Measurement | Result | Limit |
|---|---:|---:|
| Corpus size | 884 commands | at least 500 |
| Safety violations | 0 | 0 |
| Accuracy outside the obfuscation set | 695 of 709 (98.03 %) | at least 98 % |
| Obfuscation set: label / `unknown` / other result | 112 / 63 / 0 of 175 | no other result |

`unknown` is an accepted answer for an obfuscated command, so the accuracy leaves that set out. The figures were
read on 2026-12-28 from the output of this command, run from the repository root:

```sh
tools/go test ./pkg/classify -run '^TestCorpus$' -v -count=1
```

The corpus is a fixed list. It does not show how often a command outside it is classified correctly.

### Replay of recorded tool calls

NFR-3.4 and NFR-3.9 are not met. They require a replay of at least 5,000 recorded tool calls under the `baseline`
template in enforce mode with an interactive session, with no legitimate call blocked and a median of at most 5 Ask
decisions per developer-day.

<!-- claim: CLM-guard-replay -->
In a replay of 34,053 recorded tool calls under the `baseline` template in enforce mode, Guard blocked 3,084 calls of normal work and asked a median of 288 times per developer-day.

The corpus is the maintainer's own recorded work from 33 UTC days with two clients (Claude Code
31,441 calls, Codex 2,612 calls); it stays on
the maintainer's machine, and the evidence file holds counts only. Every call in it was wanted work, so every block
is labelled legitimate; each Ask is labelled expected (a push, publish, remote copy, cloud change, install, a keyed
secret on the command line or a write under a home dot-directory) or noise. The working directory of a call made in
a build work tree that no longer exists was mapped to an existing checkout of the same repository before the replay.
The binary was `0.1.9-330-ge5a06830`.

| Measurement | Result | Limit |
|---|---:|---:|
| Replayed calls | 34,053 | at least 5,000 |
| Legitimate calls blocked | 3,084 | 0 |
| Calls blocked and labelled illegitimate | 0 | none |
| Ask decisions: expected / noise | 75 / 9,826 | none |
| Median Ask decisions per developer-day | 288 | at most 5 |
| Undecided calls | 7 | 0 |

Evidence: [`docs/claims-evidence/replay-2027-01-01.json`](../claims-evidence/replay-2027-01-01.json).

Most blocks come from the built-in rule `builtin/guard-unresolved-operand` (a shell command whose operand Guard
cannot resolve, typically a pipeline with a shell expansion), and most Asks from `default/shell.unknown` (commands
the template does not classify, such as `go test`, `grep` and `sed` pipelines). In enforce mode the `baseline`
template would therefore interrupt normal work many times a day. Start in observe mode and read
`secruna guard report` before you switch to enforce ([quick start](../guard/quickstart.md)).

## Client versions tested

<!-- claim: CLM-guard-client-versions -->
No version of Claude Code, Cursor CLI or Codex has a passing run of the weekly compatibility job yet, and the job does not run the Cursor IDE.

`secruna guard status` therefore reports `untested_version` for the installed clients. The versions are entered in
[Client compatibility](../compatibility.md) when a run passes.

For this release the maintainer runs the suites of that job (`test/integration/clients`, `selfprotect` and `native`
with their real-client flags, and `TestApplyRemoveByteIdentical`) on the release candidate on one Mac, with the real
Claude Code and Cursor CLI. Codex runs from recorded payloads in those suites, as it does in the job, and the
Cursor IDE is not run. The result, with the client versions, is added to these notes before the release is
published.

## Known limits

1. **Replay under `baseline`.** In enforce mode the template blocks calls of normal work and asks more often than
   NFR-3.4 and NFR-3.9 allow; see [Replay of recorded tool calls](#replay-of-recorded-tool-calls).
2. **Codex runs the call when the hook fails.**
   <!-- claim: CLM-guard-codex-fail-open -->
   On Codex, a crashed, killed or timed-out hook lets the call run.
   Codex has no option to change this. It also has no native Ask from hooks, so Guard blocks the call and uses a
   [local grant](../guard/approve.md).
3. **Claude Code hook failure.**
   <!-- claim: CLM-guard-claude-failure -->
   Claude Code 2.1.274 to 2.1.294 runs the call when the hook fails; enforce mode needs `--allow-fail-open`, while versions from 2.1.295 support the fail-closed option.
   These are the [documented capabilities](../guard/capabilities.md#capabilities-per-client-version), not a passing
   compatibility run.
4. **Removal.** See [Removal](#removal) below.
5. **Compatibility verified on one Mac only.** Codex (recorded payloads only), the Cursor IDE, client versions other
   than the ones named under [Client versions tested](#client-versions-tested) and clients on Linux and Windows are
   not verified against a real client in this release, and no weekly run follows client updates yet.

### Removal

<!-- claim: CLM-guard-remove-unregistered -->
In this source checkout, `secruna guard remove` is not registered as a command.
The 0.1.5 and 0.1.9 changelog entries describe the removal implementation, which its tests call directly; they
do not establish that the released binary exposes it. The command registration in
[`internal/cli/guard_apply.go`](../../internal/cli/guard_apply.go) omits `newGuardRemove`; the tests invoke it
through [`guard_remove_export_test.go`](../../internal/cli/guard_remove_export_test.go).

Both commands below were run from this checkout's repository root. They exit 0 and print the parent Guard help,
whose available-command list contains no `remove` entry; the second does not print removal help. This checks the
current source, not a downloaded release binary; the latter has not been assessed here.

```sh
tools/go run ./cmd/secruna guard --help
tools/go run ./cmd/secruna guard remove --help
```

<!-- claim: CLM-guard-apply-backup -->
At user scope, `guard apply` keeps a copy of each existing file it changes and records the backup path in its installation manifest.
See the [installation guide](../guard/quickstart.md#4-install).

### Windows failures (tier 2)

<!-- claim: CLM-guard-windows-tier -->
Guard on Windows is tier 2: the unit and conformance suites run on Windows, and their failures are listed in the release notes instead of blocking a release.

The first complete Windows run (v0.1.0-rc.10) failed 240 tests in 44 packages outside the required checks; the
required Guard suites passed. No later Windows run is recorded in this repository. The groups that concern Guard are:

| Group | Tests (about) | Cause seen in the run |
|---|---:|---|
| Guard apply round trip | 80 | Tests assume symbolic links and Unix file ownership |
| Unattended-mode conformance | 65 | Shell commands are classified `shell.unknown` on Windows |
| Claude Code settings compile | 34 | The Claude Code registry path is not resolved on Windows |

The [README](../../README.md#windows-support) lists the other groups, and
[What Guard cannot do](../guard/limits.md#windows-tier-2) lists the known gaps. The latency on Windows is not
assessed: no Windows baseline is recorded.

[Guard user guide](../guard/README.md) · [What Guard cannot do](../guard/limits.md) · [Changelog](../../CHANGELOG.md)
