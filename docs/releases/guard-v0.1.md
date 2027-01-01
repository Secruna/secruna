# Secruna Guard v0.1 release notes

Guard v0.1 is part of the `secruna` binary and has the status early access. These notes state what was measured,
which budgets were missed and what has not been assessed. Three points matter most:

1. The latency budget of the hook (NFR-3.1) and the lock budget of the event log (NFR-3.5) are not met.
2. The replay of recorded tool calls (NFR-3.4, NFR-3.9) has no recorded result.
3. No installed client version has a passing compatibility run.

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
| NFR-3.1 hook latency, reference machine | not met | [`docs/claims-evidence/latency-2026-12-28.json`](../claims-evidence/latency-2026-12-28.json) |
| NFR-3.1 hook latency, CI baseline | not assessed: no baseline is recorded | [`bench/README.md`](../../bench/README.md) |
| NFR-3.3 classifier safety and accuracy | met | test `TestCorpus` in `pkg/classify`, corpus [`commands.jsonl`](../../testdata/corpus/commands.jsonl) |
| NFR-3.4 replay safety | not assessed | none |
| NFR-3.5 lock hold time | not met | [`docs/claims-evidence/latency-2026-12-28.json`](../claims-evidence/latency-2026-12-28.json) |
| NFR-3.9 Ask budget | not assessed | none |

### Hook latency

NFR-3.1 is not met. The budget per hook process is p50 20 ms, p95 50 ms and p99 150 ms; the budget per Cursor tool
call, for which two hook processes can start, is p95 100 ms. Every client and event exceeded each of them in both runs.

<!-- claim: CLM-guard-hook-latency -->
On an Apple M4, one Guard hook process of `v0.1.9-rc.1` with a 200-rule policy took p50 111 to 171 ms, p95 139 to 287 ms and p99 174 to 2014 ms across the clients and events of the second of two runs; the p50 and p95 of the first run were higher.

The figures were measured on 2026-12-28 on an Apple M4 with 32 GB and macOS 15.1; an M1 was not measured. NFR-0.5
names an Apple M1 with 8 GB, which is expected to be slower. Desktop applications kept running during the
measurement; the mean 1-minute load average was 8.48 in run 1 and 4.33 in run 2.

Per hook process, 500 calls per row, in milliseconds:

| Run | Client | Event | p50 | p95 | p99 | Failed closed |
|---|---|---|---:|---:|---:|---:|
| 1 | claude-code | PreToolUse | 116.6 | 252.9 | 2012.8 | 88 |
| 1 | codex | PreToolUse | 121.8 | 279.5 | 2013.7 | 84 |
| 1 | cursor | beforeMCPExecution | 114.4 | 182.8 | 281.9 | 95 |
| 1 | cursor | beforeReadFile | 115.7 | 204.1 | 265.5 | 45 |
| 1 | cursor | beforeShellExecution | 178.1 | 334.4 | 2013.5 | 75 |
| 1 | cursor | preToolUse | 118.9 | 222.9 | 297.3 | 45 |
| 2 | claude-code | PreToolUse | 112.4 | 225.9 | 2012.5 | 88 |
| 2 | codex | PreToolUse | 116.2 | 220.1 | 2013.9 | 84 |
| 2 | cursor | beforeMCPExecution | 111.2 | 138.7 | 174.0 | 95 |
| 2 | cursor | beforeReadFile | 111.9 | 154.0 | 219.3 | 45 |
| 2 | cursor | beforeShellExecution | 170.8 | 287.5 | 2013.2 | 75 |
| 2 | cursor | preToolUse | 114.0 | 204.1 | 234.4 | 45 |

"Failed closed" counts the calls that the hook did not answer with a decision. The benchmark corpus holds some
payloads that the hook refuses by design; the evidence does not separate them from other failures. A p99 of about
2,013 ms lies at the hook's own deadline of 2 seconds.

Per Cursor tool call, the sum of the `preToolUse` process and the process of the named event, in milliseconds:

| Run | Event | p50 | p95 | p99 |
|---|---|---:|---:|---:|
| 1 | beforeMCPExecution | 223.3 | 350.6 | 463.9 |
| 1 | beforeReadFile | 226.4 | 354.6 | 481.6 |
| 1 | beforeShellExecution | 356.9 | 650.9 | 4028.2 |
| 2 | beforeMCPExecution | 217.6 | 273.4 | 342.4 |
| 2 | beforeReadFile | 218.2 | 282.2 | 351.4 |
| 2 | beforeShellExecution | 340.2 | 527.8 | 4026.6 |

A separate run with step timings attributes most of the time to three steps: step 3, parse and normalise (p50
64 ms); step 6, policy load (p50 27 ms); and step 7, classify (p95 90 ms).

### Memory and concurrency

NFR-3.5 is not met: the event log lock was held for longer than its budget. The run wrote 16,000 records from 16
parallel workers; none was missing or duplicated and the hash chain was intact.

| Measurement | Result | Budget | Within budget |
|---|---:|---:|---|
| Peak resident memory | 36.4 MiB | below 40 MiB | yes |
| Lock hold time, p99 | 11.3 ms | 5 ms | no |
| Lock hold time, maximum | 96.7 ms | 20 ms | no |

Evidence: [`docs/claims-evidence/latency-2026-12-28.json`](../claims-evidence/latency-2026-12-28.json).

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

NFR-3.4 and NFR-3.9 are not assessed. They require a replay of at least 5,000 recorded tool calls under the
`baseline` template, with no legitimate call blocked and a median of at most 5 Ask decisions per developer-day. No
result is recorded in `docs/claims-evidence/`. The release measurement requirements remain unmet: "not assessed"
is not a passing replay result. A recorded replay must supply the call count, legitimate blocks, review of every
Ask and median Asks per developer-day, together with its evidence file, before these requirements can be met.

| Measurement | Result | Limit |
|---|---|---:|
| Replayed calls | not assessed | at least 5,000 |
| Legitimate calls blocked | not assessed | 0 |
| Median Ask decisions per developer-day | not assessed | at most 5 |

Start in observe mode and read `secruna guard report` before you switch to enforce
([quick start](../guard/quickstart.md)).

## Client versions tested

<!-- claim: CLM-guard-client-versions -->
No version of Claude Code, Cursor CLI or Codex has a passing run of the weekly compatibility job yet, and the job does not run the Cursor IDE.

`secruna guard status` therefore reports `untested_version` for the installed clients. The versions are entered in
[Client compatibility](../compatibility.md) when a run passes.

## Known limits

1. **Latency.** Each hook process takes longer than its budget (NFR-3.1), and the event log lock is held for longer
   than its budget (NFR-3.5); see [Hook latency](#hook-latency) and
   [Memory and concurrency](#memory-and-concurrency).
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
assessed: no baseline is recorded.

[Guard user guide](../guard/README.md) · [What Guard cannot do](../guard/limits.md) · [Changelog](../../CHANGELOG.md)
