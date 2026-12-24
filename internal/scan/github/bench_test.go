// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package github_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/github"
	"github.com/secruna/secruna/internal/scan/github/ghsim"
	"github.com/secruna/secruna/internal/scan/rules"
)

// org300Budget is the target of NFR-2.1: organisation mode scans 300
// repositories in at most 15 minutes within the primary rate limit.
const org300Budget = 15 * time.Minute

// org300 is one run of organisation mode over a simulated organisation:
// what the scan returned, the simulator's request log, the simulated time
// the run took (the clock is the simulator's, moved by its latency and by
// the waits of the client) and, when a stopwatch was given, the real time
// that the client and the scan stages took.
type org300 struct {
	res     github.Result
	err     error
	log     []ghsim.Entry
	elapsed time.Duration
	real    time.Duration
}

// stopwatch reads real time for a run; nil measures none. Only the benchmark
// passes one: the unit tests read no real clock.
type stopwatch func() time.Duration

// runOrg300 scans bench-org-300 (ghsim.Bench300: 300 repositories, 150 ms
// latency, 5,000 requests per hour, two injected secondary-limit answers)
// with the settings request of every repository, the most requests a run
// sends. Archived repositories and forks are included, so that all 300 are
// scanned. mutate changes the simulator, wrap puts a handler in front of it.
// stages are the scan stages; nil is a stand-in that walks each tree. The
// time inside the simulator is not real time of the run: its latency is on
// the simulated clock.
func runOrg300(ctx context.Context, mutate func(*ghsim.Config), wrap func(http.Handler) http.Handler, stages github.Pipeline, watch stopwatch) (org300, error) {
	e := &env{clock: ghsim.NewClock(start()), files: catalogue()}

	cfg := ghsim.Bench300(1, e.files, e.clock)
	if mutate != nil {
		mutate(&cfg)
	}

	sim, err := ghsim.New(cfg)
	if err != nil {
		return org300{}, err
	}

	var h http.Handler = sim
	if wrap != nil {
		h = wrap(sim)
	}

	var answering time.Duration // requests are sent one after the other

	if watch != nil {
		next := h
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			from := watch()
			next.ServeHTTP(w, r)
			answering += watch() - from
		})
	}

	e.sim, e.wire = sim, &wire{h: h}

	c, err := github.New(e.config())
	if err != nil {
		return org300{}, err
	}

	w, err := discover.NewWalker(discover.WalkConfig{Patterns: discover.RepoPatterns(discover.Table()), Tracked: discover.AllTracked})
	if err != nil {
		return org300{}, err
	}

	if stages == nil {
		stages = (&pipe{w: w}).run
	}

	var from time.Duration
	if watch != nil {
		from = watch()
	}

	run := org300{}
	run.res, run.err = c.Scan(ctx, github.Options{
		Org: cfg.Org, Filter: github.Filter{IncludeArchived: true, IncludeForks: true}, Settings: true,
		Pipeline: stages,
	})
	run.log, run.elapsed = sim.Log(), e.clock.Now().Sub(start())

	if watch != nil {
		run.real = watch() - from - answering
	}

	return run, nil
}

// check is the gate of bench-org-300. It returns what is wrong with a run
// over repos repositories, nothing when the run holds: every repository was
// scanned, simulated and real time together are within the budget, and no request was
// sent while x-ratelimit-remaining was 0 or without a token. A run that did
// not finish, or of which nothing is known, never holds.
func (r org300) check(repos int, budget time.Duration) []string {
	var bad []string

	done := 0

	for _, o := range r.res.Repos {
		if o.Status == github.StatusDone && !o.Resumed {
			done++
		}
	}

	if r.err != nil || !r.res.Complete || done != repos || len(r.res.Repos) != repos {
		bad = append(bad, fmt.Sprintf("the run scanned %d of %d repositories (returned %d, complete %v, error %v)",
			done, repos, len(r.res.Repos), r.res.Complete, r.err))
	}

	if len(r.log) == 0 || r.elapsed <= 0 {
		bad = append(bad, "the run sent no request or took no simulated time: nothing was measured")
	}

	if r.elapsed+r.real > budget {
		bad = append(bad, fmt.Sprintf("simulated total time %s and real time %s: the sum is above the budget of %s", r.elapsed, r.real, budget))
	}

	for _, l := range r.log {
		switch {
		case !l.TokenPresent:
			bad = append(bad, fmt.Sprintf("request %d (%s %s) was sent without a token", l.Seq, l.Method, l.Path))
		case l.RemainingBefore == 0:
			bad = append(bad, fmt.Sprintf("request %d (%s %s) was sent while x-ratelimit-remaining was 0", l.Seq, l.Method, l.Path))
		}
	}

	return bad
}

// refusals counts the answers of a log that refused a request for a rate limit.
func refusals(log []ghsim.Entry) (n int) {
	for _, l := range log {
		if l.Status == http.StatusForbidden || l.Status == http.StatusTooManyRequests {
			n++
		}
	}

	return n
}

// exhausted counts the answers of a log that left x-ratelimit-remaining at 0.
func exhausted(log []ghsim.Entry) (n int) {
	for _, l := range log {
		if l.Resource != "" && l.Remaining == 0 {
			n++
		}
	}

	return n
}

// BenchmarkOrg300 is bench-org-300 (NFR-2.1): one iteration scans the 300
// repositories of the simulated organisation with the stages of the engine
// and every built-in rule. It fails when the simulated total time plus the
// real time of the client and the stages is above 15 minutes, when a request
// was sent while x-ratelimit-remaining was 0, when the run used up the
// primary limit, or when the run is not the fixture's: 300 repositories
// scanned, both injected secondary-limit answers met and waited out, and at
// least the 150 ms latency per request on the clock. It prints both times.
// The run sends more requests than one batch per 25 files of the whole
// organisation would need, because a blob batch never spans repositories.
func BenchmarkOrg300(b *testing.B) {
	all, err := new(rules.Catalogue).Rules()
	if err != nil {
		b.Fatalf("rules: %v", err)
	}

	stages := engine.GitHubPipeline(engine.Options{Rules: all})

	var run org300

	for b.Loop() {
		var err error
		if run, err = runOrg300(b.Context(), nil, nil, stages, b.Elapsed); err != nil {
			b.Fatalf("bench-org-300: %v", err)
		}

		for _, p := range run.check(300, org300Budget) {
			b.Errorf("bench-org-300: %s", p)
		}

		if n, floor := refusals(run.log), time.Duration(len(run.log))*150*time.Millisecond+2*time.Minute; n != 2 || len(run.log) < 600 || run.elapsed < floor {
			b.Errorf("bench-org-300: %d refusals (want the 2 injected), %d requests (want at least 600), simulated time %s (want at least %s: latency and two waits of 60 s)",
				n, len(run.log), run.elapsed, floor)
		}

		if n := exhausted(run.log); n != 0 || run.real <= 0 {
			b.Errorf("bench-org-300: the primary limit was used up %d times (want never), real time %s (want it measured)", n, run.real)
		}

		if b.Failed() {
			b.FailNow()
		}
	}

	b.ReportMetric(run.elapsed.Seconds(), "simulated-s/op")
	b.ReportMetric(run.real.Seconds(), "real-s/op")
	b.ReportMetric(float64(len(run.log)), "requests/op")
	b.Logf("bench-org-300: simulated total time %s for %d repositories (budget %s), %d requests, %d secondary-limit answers; real time of client and scan stages %s",
		run.elapsed, len(run.res.Repos), org300Budget, len(run.log), refusals(run.log), run.real.Round(time.Millisecond))
}

// small reduces the organisation to 30 small repositories without injected
// answers. The controls of the gate run on it with the unit tests: a run
// over the whole organisation takes about a minute of real time.
func small(c *ghsim.Config) { c.Repos, c.MaxEntries, c.Inject = 30, 90, nil }

// TestOrg300GateFailsAboveTheBudget is the negative control of the budget:
// behind an API that answers in 15 s instead of 150 ms the run takes more
// than 15 minutes, and the gate of the benchmark says so and nothing else.
// The same run at 150 ms holds, so the latency alone decides.
func TestOrg300GateFailsAboveTheBudget(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		latency time.Duration
		over    bool
	}{{150 * time.Millisecond, false}, {15 * time.Second, true}} {
		run, err := runOrg300(t.Context(), func(c *ghsim.Config) { small(c); c.Latency = tc.latency }, nil, nil, nil)
		if err != nil {
			t.Fatalf("run: %v", err)
		}

		bad := run.check(30, org300Budget)
		if tc.over && (len(bad) != 1 || !strings.Contains(bad[0], "is above the budget of 15m0s") || run.elapsed <= org300Budget) {
			t.Errorf("latency %s, simulated time %s: the gate reported %q, want only the budget", tc.latency, run.elapsed, bad)
		}

		if !tc.over && len(bad) != 0 {
			t.Errorf("latency %s, simulated time %s: the gate reported %q, want nothing", tc.latency, run.elapsed, bad)
		}
	}
}

// TestOrg300GateCountsRealTime is the negative control of the real time: a
// run of 10 simulated minutes holds with 5 minutes of real time and fails
// above that. The stopwatch of the second half advances one second per
// reading; the time it counts inside the simulator is left out.
func TestOrg300GateCountsRealTime(t *testing.T) {
	t.Parallel()

	run := org300{res: github.Result{Complete: true}, log: []ghsim.Entry{{TokenPresent: true, RemainingBefore: 1}}, elapsed: 10 * time.Minute, real: 5 * time.Minute}
	if bad := run.check(0, org300Budget); len(bad) != 0 {
		t.Errorf("10 and 5 minutes: the gate reported %q, want nothing", bad)
	}

	run.real += time.Second
	if bad := run.check(0, org300Budget); len(bad) != 1 || !strings.Contains(bad[0], "is above the budget of 15m0s") {
		t.Errorf("one second more: the gate reported %q, want only the budget", bad)
	}

	var ticks time.Duration

	run, err := runOrg300(t.Context(), small, nil, nil, func() time.Duration { ticks += time.Second; return ticks })
	if err != nil {
		t.Fatalf("run: %v", err)
	}

	// Two readings around the run and two around each answer: the second
	// before each answer and the one before the end belong to the run.
	if want := time.Duration(len(run.log)+1) * time.Second; len(run.log) == 0 || run.real != want {
		t.Errorf("real time %s over %d requests, want %s", run.real, len(run.log), want)
	}
}

// TestOrg300WaitsAtZeroRemaining makes the rate-limit half of the gate
// bite: with a primary limit of 25 requests per hour the run uses up the
// limit several times. No request leaves while x-ratelimit-remaining is 0,
// the client waits for the reset instead, and so the run is far above the
// budget, which is all the gate reports.
func TestOrg300WaitsAtZeroRemaining(t *testing.T) {
	t.Parallel()

	run, err := runOrg300(t.Context(), func(c *ghsim.Config) { small(c); c.PrimaryLimit = 25 }, nil, nil, nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}

	bad := run.check(30, org300Budget)
	if len(bad) != 1 || !strings.Contains(bad[0], "is above the budget") {
		t.Errorf("the gate reported %q, want only the budget", bad)
	}

	if n := exhausted(run.log); n < 3 || refusals(run.log) != 0 {
		t.Errorf("remaining reached 0 %d times (want at least 3), %d refusals (want none)", n, refusals(run.log))
	}
}

// blind rewrites x-ratelimit-remaining of every answer to 100, so that the
// client cannot see the limit run out: a stand-in for a client that does
// not read the header.
func blind(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		next.ServeHTTP(rec, r)

		for k, v := range rec.Header() {
			w.Header()[k] = v
		}

		w.Header().Set("X-RateLimit-Remaining", "100")
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	})
}

// TestOrg300GateCatchesARequestAtZeroRemaining is the negative control of
// the rate-limit half: behind answers that hide the remaining count the
// client sends at 0, and the gate names the request.
func TestOrg300GateCatchesARequestAtZeroRemaining(t *testing.T) {
	t.Parallel()

	run, err := runOrg300(t.Context(), func(c *ghsim.Config) { small(c); c.PrimaryLimit = 25 }, blind, nil, nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}

	bad := strings.Join(run.check(30, 24*time.Hour), "\n")
	if !strings.Contains(bad, "was sent while x-ratelimit-remaining was 0") {
		t.Errorf("the gate did not report a request at 0 remaining:\n%s", bad)
	}
}

// TestOrg300GateFailsClosed: a run of which nothing is known, a run that was
// cut short and a run that sent a request without a token never hold.
func TestOrg300GateFailsClosed(t *testing.T) {
	t.Parallel()

	if bad := (org300{}).check(300, org300Budget); len(bad) < 2 {
		t.Errorf("an empty run: the gate reported %q, want the repositories and the measurement", bad)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	run, err := runOrg300(ctx, small, nil, nil, nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}

	if bad := strings.Join(run.check(30, org300Budget), "\n"); !strings.Contains(bad, "scanned 0 of 30 repositories") {
		t.Errorf("a cancelled run: the gate reported %q", bad)
	}

	anonymous := org300{log: []ghsim.Entry{{Seq: 1, Method: http.MethodGet, Path: "/orgs/acme/repos", RemainingBefore: 5000}}, elapsed: time.Second}
	if bad := strings.Join(anonymous.check(0, org300Budget), "\n"); !strings.Contains(bad, "without a token") {
		t.Errorf("a request without a token: the gate reported %q", bad)
	}
}

// workflowJob returns the text of the job name of a workflow, from its key
// to the next job key or the end; "" when the workflow has no such job.
func workflowJob(doc, name string) string {
	i := strings.Index(doc, "\n  "+name+":\n")
	if i < 0 {
		return ""
	}

	job, lines := doc[i+1:], strings.SplitAfter(doc[i+1:], "\n")
	end := len(lines[0])

	for _, line := range lines[1:] {
		// A job key: two spaces, a name, a colon, nothing after it.
		if key := strings.TrimSuffix(line, "\n"); strings.HasPrefix(key, "  ") && !strings.HasPrefix(key, "   ") &&
			!strings.HasPrefix(key, "  #") && strings.HasSuffix(key, ":") && !strings.Contains(key, " :") {
			return job[:end]
		}

		end += len(line)
	}

	return job
}

// pipefailProblem returns what is wrong with the pipefail of bench-org-300:
// without it, a failed go test behind tee would pass the step. Only the
// job's own text counts; "" when both piping steps set it.
func pipefailProblem(doc string) string {
	if strings.Count(workflowJob(doc, "bench-org-300"), "set -euo pipefail") < 2 {
		return "the two steps of bench-org-300 that pipe go test into tee need set -euo pipefail"
	}

	return ""
}

// TestPipefailCheckStaysInTheJob is the negative control of the pipefail
// check: pipefail moved out of bench-org-300 into the job after it, or no
// job bench-org-300 at all, does not pass.
func TestPipefailCheckStaysInTheJob(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../../../.github/workflows/bench.yml")
	if err != nil {
		t.Fatal(err)
	}

	doc := string(raw)
	if p := pipefailProblem(doc); p != "" {
		t.Fatalf("the workflow as it is: %s", p)
	}

	next := strings.Index(doc, "\n  concurrency-linux:\n")
	if next < 0 {
		t.Fatal("bench.yml has no job concurrency-linux after bench-org-300")
	}

	moved := strings.ReplaceAll(doc[:next], "set -euo pipefail\n", "") + strings.Replace(doc[next:], "    steps:\n",
		"    steps:\n      - run: |\n          set -euo pipefail\n          set -euo pipefail\n", 1)

	for name, d := range map[string]string{
		"pipefail moved to a later job": moved,
		"no job bench-org-300":          strings.ReplaceAll(doc, "bench-org-300:", "org:"),
	} {
		if pipefailProblem(d) == "" {
			t.Errorf("%s: the check passed", name)
		}
	}
}

// TestBenchWorkflowRunsOrg300 keeps the CI job: the bench workflow runs the
// benchmark by its exact name, once, and the negative controls of its gate.
// A benchmark that matches no name reports nothing and passes.
func TestBenchWorkflowRunsOrg300(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../../../.github/workflows/bench.yml")
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{
		"\n  bench-org-300:\n",
		"tools/go test ./internal/scan/github -run '^$' -bench '^BenchmarkOrg300$' -benchtime 1x 2>&1 | tee \"$RUNNER_TEMP/org300.txt\"",
		"grep -Eq '^BenchmarkOrg300(-[0-9]+)?[[:space:]].* simulated-s/op' \"$RUNNER_TEMP/org300.txt\"",
		"tools/go test -count=1 ./internal/scan/github -run '^TestOrg300' -v 2>&1 | tee \"$RUNNER_TEMP/org300-negctl.txt\"",
	} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("bench.yml lacks %q", want)
		}
	}

	if p := pipefailProblem(string(raw)); p != "" {
		t.Error("bench.yml: " + p)
	}

	for _, name := range []string{"TestOrg300GateFailsAboveTheBudget", "TestOrg300GateCountsRealTime", "TestOrg300WaitsAtZeroRemaining", "TestOrg300GateCatchesARequestAtZeroRemaining", "TestOrg300GateFailsClosed"} {
		if !strings.Contains(string(raw), "grep -q -- '--- PASS: "+name+" ' \"$RUNNER_TEMP/org300-negctl.txt\"") {
			t.Errorf("bench.yml does not require the negative control %s to have run and passed", name)
		}
	}
}
