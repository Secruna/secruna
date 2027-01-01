# `bench` — Benchmark baselines

Stored benchmark baselines per operating system and architecture.

| | |
|---|---|
| Licence | Apache-2.0 |
| First release | Scan v0.1 (S1) |
| Design | Design notes (private): nfr §9, tech-stack §6, scan-engine §11 |
| Status | `policy-evaluate200-darwin-arm64.txt` and `policy-evaluate200-linux-amd64.txt`: the output of `BenchmarkEvaluate200`, neither recorded on the M1 reference; `TestEvaluate200Baseline` compares their allocations with the code, no gate compares their times. `scan-linux-amd64.txt` (the gate of the job `bench-scan`) is a measurement, recorded on a linux/amd64 machine with `GOMAXPROCS` 4. `scan-darwin-arm64.txt` is **not recorded yet**: until it is measured on the M1 reference, `make bench` fails there. `baseline-linux-amd64.json` (the gate of the job `latency`) is a measurement: the report of the `bench` run 52944959877 on `ubuntu-latest` (2026-12-31, commit e65a2c30, 500 runs, 20 warm-up, the enrolled path), recorded on the maintainer's approval of 2027-01-01; per hook process p95 16.9-20.3 ms, per Cursor tool call p95 31.3-36.0 ms, peak RSS 34.6 MiB. `baseline-windows-amd64.json` (the job `latency (windows)` of `platforms.yml`) is **not recorded yet** either: until the owner copies it from the report of that job, the job only reports |

`latency.json` is the output of `benchhook latency` (schema `secruna.bench.latency/v1`): p50, p95, p99
and maximum in milliseconds per client and event (`per_process`), per Cursor tool call (`per_call`, the
sum of the `preToolUse` process and the specific-event process of one call; its `peak_rss_kib` is the
larger of the two), `cache_miss` (the first call on a fresh home), `harness_overhead` (`/usr/bin/true`, not subtracted), `peak_rss_kib`,
`harness_rss_kib` (the peak RSS of `/usr/bin/true`, sampled last: Linux carries the peak of the harness over to
the processes it starts, so a `peak_rss_kib` close to it may be the harness's and not the hook's) and, with
`--steps`, the 13 step timings. `steps_missing` counts the answered processes that wrote no step line; a hook
that fails closed writes none by design and is counted in `failed_closed` only. `failed_closed` counts, per row, the measured calls that the hook did not
answer with its pipeline (exit other than 0); a few corpus payloads are refused by design. The run stops
when a cache-miss call fails closed or every measured call of a row does, and a hook still running after
`--timeout` (default 10 s) is killed and stops the run.

Paths of the corpus: the payloads under `testdata/fixtures/hook-payloads` name the home `/home/alice`, and the
hook's functional tests replay them as written, so Linux paths stay covered there. `benchhook latency` and
`benchhook concurrency` give the hook the home a user of the host has instead: `C:/Users/alice` on Windows and,
since 2026-12-31, `/Users/alice` on macOS. On macOS `/home` is an automount point (`/etc/auto_master`), so each
lookup below it waits on the automounter (about 11 ms on the reference Mac, three of them in the parse and
normalise step), and a report with `/home` paths measured the automounter rather than the hook. Reports on
Linux are unchanged; a macOS report from before that date is not comparable with a later one.

No stored baseline and no CI job limits the median (p50) of a hook process: since 2027-01-01 NFR-3.1 reports it and
limits only p95 (50 ms) and p99 (150 ms) per hook process and p95 (100 ms) per Cursor tool call on the reference
machine (ADR 0039; before that date also p50 20 ms). The step timings of `--steps` are engineering targets for
attribution and gate nothing.

`benchhook concurrency` (jobs `concurrency and kill`, NFR-3.5) keeps no baseline here: it gates the lock hold
times at p99 ≤ 20 ms and p99.9 ≤ 100 ms and prints the maximum without gating it (ADR 0038, 2026-12-31; before
that date p99 ≤ 5 ms and maximum ≤ 20 ms). The record count, the chain and the kill test stay hard gates.

`benchhook compare` refuses a baseline that is not comparable: another schema, `goos`, `goarch`, `runs`,
`warmup` or `policy`, another number of samples in a row, or fewer `failed_closed` calls than this run.
A pull request that changes a `bench/baseline-*.json` file needs the label `gate-change-reviewed`.

## Scan baselines `scan-GOOS-GOARCH.txt`

The `goos`, `goarch` and `BenchmarkScan10k` lines that `tools/repo-checks/bench/run.sh` prints: the median
seconds per stage (`walk-s`, `git-index-s`, `parse-model-s`, `rules-s`, `report-s`) over five iterations on
`bench-10k`. The job `bench-scan` and `make bench` fail when a stage is more than 20 % slower than the
baseline of their platform, and when the baseline is absent. The line also carries `engine-s`, the
shipped `engine.Scan` timed over the same tree; it is not compared with the baseline, but the gate fails
when it exceeds 1.25 × the stages walk to rules + 0.1 s (a step of the scan that no stage times). To record one, copy those lines from the job
log (`linux/amd64`) or from `make bench` on the M1 reference (`darwin/arm64`) into the file; the pull
request needs the label `gate-change-reviewed`. A line starting `# provisional` marks a file that is not a
measurement; the gate reports regression as not assessed and fails. Compare only like with like: on a
slower or a loaded machine every stage exceeds the stored figures without a change to the code.

The figure of a stage is a median over the five iterations; the stages of a few milliseconds
(`git-index-s`, `report-s`) are timed nine times per iteration, because a single sample of them moves by
more than 20 % between two runs of the same code.

The gate also scans a repository of parser bombs (`bench-bomb`: the inputs of `tools/gen/bombs` and the YAML
set of `testdata/fixtures/parse-bombs`) five times and fails at 300 MB peak RSS, above a median of 10 s, or
when a bomb left no diagnostic or no `not_assessed` record.

The negative control (`run.sh negctl`, the last step of `bench-scan`, and `make bench-negctl`) does
not use the stored file: it runs the benchmark twice on the same machine, once with a 2 s sleep inside
the walk, and fails unless the slept run fails stage `walk` on its budget and a baseline derived from
the normal run, every stage divided by 1.25, fails every stage for regression.
