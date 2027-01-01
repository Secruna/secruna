# `tools/benchhook`

Hook latency, concurrency and replay harness.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Guard v0.1 (G1) |
| May import (besides the standard library and approved libraries) | root `internal/guard/*` |
| Imported by | — |
| Design | Design notes (private): guard-runtime §20, nfr §9 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../docs/dependency-rules.md)) |
| Status | **Prototype**: `gen-policy`, `latency [--steps]`, `compare`, `concurrency`, `kill`, `import`, `replay` |

```sh
go run ./tools/benchhook gen-policy --rules 200 --scopes 20 --mcp-servers 50 [--out FILE]
go run ./tools/benchhook latency --binary ./dist/secruna --runs 500 --warmup 20 [--steps] [--enrolled] [--timeout 10s] [--out bench/latency.json]
go run ./tools/benchhook compare --baseline bench/baseline-linux-amd64.json [--current bench/latency.json]
go run -tags benchlock ./tools/benchhook concurrency --workers 16 --calls 1000 [--binary FILE] [--midnight T] [--step 10ms]
go run -tags benchlock ./tools/benchhook kill --kills 200 [--workers 8] [--max-delay D] [--binary FILE]
go run ./tools/benchhook import --from claude-transcripts --from guard-log [--out ~/.secruna-bench/corpus]
go run ./tools/benchhook replay --binary ./dist/secruna --template baseline --mode enforce --session interactive [--labels FILE] [--checkouts DIR]
```

`import` (§20.4) writes one hook payload per tool call to `<out>/<client>/<event>/<UTC date>-<hash>.json` and
exits with 2 when `--out` is inside a git work tree: the corpus is Content and is never committed. `replay` runs
every payload through `secruna guard hook` with a fresh `SECRUNA_HOME` holding the template in the given mode,
writes `review/blocked.jsonl` and `review/ask.jsonl` (default `~/.secruna-bench/review`), applies the owner's
label file (`{"id": …, "label": "legitimate" | "illegitimate" | "expected" | "noise"}` per line), writes the
aggregate-only `docs/claims-evidence/replay-<date>.json` and prints `PASS` or one `FAIL:` line per violation
(legitimate, unlabelled or undecided entries, a median above 5 Asks per UTC day, fewer than 5,000 calls, 10 days
or 2 clients); a failed gate exits with 1. A call is undecided when the hook logged no decision, failed closed,
or gave the client an answer that contradicts the logged decision. Progress goes to stderr every 500 calls.

Limits of the corpus: a transcript payload carries the permission mode the transcript last stated (`default`
before any); a guard-log payload carries the redacted arguments, so a decision that depends on the exact value of
a secret can differ at replay. `--checkouts` rewrites a missing `cwd` to the checkout directly under `DIR` that has
the same remote (`origin`, else the first), whatever its directory name. `import` records that remote in the corpus: from the
guard log, or for a transcript from the `cwd`, which must still exist at import. Without a recorded remote, also in a
corpus of an older `import`, the `cwd` is kept; import again into an empty directory to record it. A Cursor guard-log payload has the shape of
its native event, but the log keeps no generation, workspace roots, sandbox flag or MCP server URL: the working
directory is the only root, and a rule that pins the identity of an MCP server can decide differently at replay.
A Cursor record without a member that its event needs is skipped and counted.

`latency` builds nothing: `--binary` names the program under test. Build it with
`tools/go build -o dist/secruna ./cmd/secruna`, adding `-tags benchsteps` for `--steps`. `latency` prints its
progress in rounds to standard error. A hook process still running after `--timeout` (3 s to 10 min, default
10 s) is killed and stops the run. `--enrolled` makes each home look enrolled, so that the hook starts
`secruna sync` detached; the run stops when the first call of a home started none. The device record is not a
complete enrolment: that sync ends at once and contacts no server. `compare` exits with 1 when a p95 (per hook
process or per Cursor tool call) is more than 20 % above the baseline, when the peak RSS reaches 40 MiB,
or when a figure or the baseline is missing.

Without `--binary`, `concurrency` and `kill` build `secruna` with `-tags benchlock,testkeys` into a
temporary directory, from the repository around the working directory: `benchlock` makes each hook write its lock hold
times to stderr, and only such a build honours `SECRUNA_TEST_NOW` (the `testkeys` constant keeps the
variable out of release builds). `concurrency` exits with 1 unless the log holds exactly workers × calls
records in at least two daily files with consecutive `seq`, no duplicate `seq`, a verifying chain, and
lock hold p99 ≤ 20 ms and p99.9 ≤ 100 ms; it prints the maximum hold and gates nothing on it (NFR-3.5,
ADR 0038). After the last hook, both append the records that still wait for the
lock, as the next hook would. `concurrency` goes on when a hook fails and counts it by the kind that the hook
names. For a hook that names none it prints the exit code, the signal, the elapsed time against the hook's own
deadline and the last 512 bytes of stderr, grouped: `start_failure`, `signal`, `benchhook_timeout` (killed by
this program) or `unknown` (any other non-zero exit). `kill` exits with 1 unless the chain verifies after at least
`--kills` hooks died by `SIGKILL`; `--max-delay 0` (the default) spreads the kills over 1.5 × the
duration of a warm hook. It also fails when a hook that ended by itself and reported its append has no
record, when a hook has two, when no timed hook wrote, or when no torn tail was recovered. Both read the
verdict on the chain from `secruna guard log --verify` of the binary under test.
