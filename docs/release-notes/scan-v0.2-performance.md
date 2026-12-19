# Scan v0.2 performance: simulated organisation mode

This page records one run of the benchmark `bench-org-300` (NFR-2.1: organisation mode scans 300 repositories in
at most 15 minutes within the GitHub API primary rate limit). The benchmark drives the organisation-mode library
against a simulated GitHub API: 300 repositories, 150 ms latency per request, a primary rate limit of 5,000
requests per hour and two injected secondary-limit answers. No network is used and no real time is measured: the
time is the simulator's clock, moved by its latency and by the waits of the client. The `secruna` binary does
not offer organisation mode yet, so this is not a measurement of a command a user can run.

Recorded on 2026-12-19 at commit `1a7de7fc` with Go 1.27.5 on an Apple M4:

```sh
tools/go test -run '^$' -bench BenchmarkOrg300 -benchtime 1x -count=1 ./internal/scan/github/
```

```text
BenchmarkOrg300-3   	       1	64624039625 ns/op	      1005 requests/op	       270.8 simulated-s/op
    bench_test.go:177: bench-org-300: simulated total time 4m30.75s for 300 repositories (budget 15m0s), 1005 requests, 2 secondary-limit answers
```

| Measurement | Result | Limit | Within limit |
|---|---:|---:|---|
| Simulated time for 300 repositories | 4m30.75s | 15 minutes | yes |
| Requests | 1005 requests | 5,000 per hour (primary rate limit) | yes |

The simulated time does not depend on the machine; `ns/op` is the wall-clock time of the simulation and is not a
figure of the scan. The CI job `bench-org-300` of `.github/workflows/bench.yml` runs the same benchmark on a
release tag. A run against a real organisation is not part of this page: NOT ASSESSED (pending).
