// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/platform/fslock"
)

// TestPipelineReleaseClock exercises the actual gate, including benchlock without testkeys.
// This integration test brackets each real child process with the host clock.
func TestPipelineReleaseClock(t *testing.T) {
	for _, tags := range []string{"", "benchlock", "testkeys", "benchlock,testkeys"} {
		t.Run("tags="+tags, func(t *testing.T) {
			bin := pipelineBinary(t, tags)
			if tags == "" {
				raw, err := os.ReadFile(bin)
				if err != nil {
					t.Fatal(err)
				}
				for _, name := range []string{testNowVar, tearPauseVar} {
					if bytes.Contains(raw, []byte(name)) {
						t.Fatalf("release binary contains %s", name)
					}
				}
			}
			for _, value := range []string{"2001-01-01T23:59:59Z", "invalid"} {
				t.Run(value, func(t *testing.T) {
					home := permissiveHome(t)
					start := time.Now()
					_, stderr, code := runHookEnv(t, bin, home, 1, map[string]string{testNowVar: value})
					end := time.Now()
					records := pipelineRecords(t, home)
					if tags == "benchlock,testkeys" && value == "invalid" {
						if code != exitFailClosed || len(records) != 0 {
							t.Fatalf("invalid clock: exit=%d records=%d", code, len(records))
						}
						return
					}
					if code != 0 || len(records) != 1 {
						t.Fatalf("hook: exit=%d records=%d stderr=%q", code, len(records), stderr)
					}
					if tags == "benchlock,testkeys" {
						start = time.Date(2001, 1, 1, 23, 59, 59, 0, time.UTC)
						end = start.Add(LocalDeadline)
					} else if strings.Contains(stderr, "lock_hold_ns") {
						t.Fatal("release clock build enabled benchlock output")
					}
					if err := recordClockViolation(records[0], start, end); err != nil {
						t.Fatal(err)
					}
				})
			}
		})
	}
}

func recordClockViolation(record map[string]any, start, end time.Time) error {
	stamp, ok := record["ts"].(string)
	ts, err := time.Parse(time.RFC3339Nano, stamp)
	// Records truncate to milliseconds; compare at that same precision.
	if !ok || err != nil || ts.Before(start.Truncate(time.Millisecond)) || ts.After(end) {
		return fmt.Errorf("record clock %q outside process interval [%s, %s]", stamp, start, end)
	}
	return nil
}

// A release gate accidentally enabled in pipeline must fail the same timestamp assertion.
func TestPipelineReleaseClockNegativeControl(t *testing.T) {
	t.Parallel()
	if err := recordClockViolation(map[string]any{"ts": "2001-01-01T23:59:59Z"}, realNow(), realNow()); err == nil {
		t.Fatal("the release-clock assertion accepted the benchmark clock")
	}
}

// Build deliberately broken gates without editing the source tree. The same record-clock
// assertion must reject both an unconditional seam and benchlock without testkeys.
func TestPipelineReleaseClockBrokenBuilds(t *testing.T) {
	source, err := os.ReadFile("pipeline.go")
	if err != nil {
		t.Fatal(err)
	}
	const gate = "if keysets.TestKeys && benchlockActive() {"
	if bytes.Count(source, []byte(gate)) != 1 {
		t.Fatal("expected exactly one pipeline benchlock gate to mutate")
	}
	for _, mutation := range []struct{ condition, tags string }{{"true", ""}, {"benchlockBuild()", "benchlock"}} {
		t.Run(mutation.condition, func(t *testing.T) {
			dir := t.TempDir()
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			replacement := filepath.Join(dir, "pipeline.go")
			broken := bytes.Replace(source, []byte(gate), []byte("if "+mutation.condition+" {"), 1)
			if err := root.WriteFile("pipeline.go", broken, 0o600); err != nil {
				t.Fatal(err)
			}
			original, err := filepath.Abs("pipeline.go")
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(map[string]any{"Replace": map[string]string{original: replacement}})
			if err != nil {
				t.Fatal(err)
			}
			overlay := filepath.Join(dir, "overlay.json")
			if err := root.WriteFile("overlay.json", raw, 0o600); err != nil {
				t.Fatal(err)
			}
			bin, goTool := filepath.Join(dir, "secruna"), "../../../tools/go"
			if runtime.GOOS == "windows" {
				bin, goTool = bin+".exe", "go"
			}
			cmd := exec.CommandContext(t.Context(), goTool, "build", "-overlay="+overlay, "-tags="+mutation.tags, "-o", bin, "../../../cmd/secruna")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("build broken gate: %v: %s", err, out)
			}
			home := permissiveHome(t)
			start := time.Now()
			_, stderr, code := runHookEnv(t, bin, home, 1, map[string]string{testNowVar: "2001-01-01T23:59:59Z"})
			end := time.Now()
			records := pipelineRecords(t, home)
			if code != 0 || len(records) != 1 {
				t.Fatalf("broken build did not reach append: exit=%d records=%d stderr=%q", code, len(records), stderr)
			}
			if err := recordClockViolation(records[0], start, end); err == nil {
				t.Fatal("release-clock assertion missed the broken pipeline gate")
			} else {
				t.Logf("broken pipeline gate rejected: %v", err)
			}
		})
	}
}

// realNow stands in for time.Now: the unit tests use no real clock.
func realNow() time.Time { return time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC) }

func testNowEnv(v string) func(string) string {
	return func(key string) string {
		if key == testNowVar {
			return v
		}
		return ""
	}
}

// movingClock is an injected clock that the test advances.
type movingClock struct{ t time.Time }

func (c *movingClock) now() time.Time { return c.t }

// TestReleaseBuildIgnoresTestNow: a build that is not a benchlock build
// (this unit-test build, like a release build) keeps its real clock although SECRUNA_TEST_NOW is set,
// both in the clock selection and through the seam the pipeline calls.
func TestReleaseBuildIgnoresTestNow(t *testing.T) {
	t.Parallel()

	if benchlockActive() {
		t.Fatal("the unit-test build honours SECRUNA_TEST_NOW; it must not")
	}

	env := testNowEnv("2001-01-01T23:59:59Z")
	clock := realNow

	now, err := testClock(false, env, clock)
	if err != nil || now == nil || !now().Equal(realNow()) {
		t.Fatalf("testClock(off) gave an error %v or a clock other than the real one", err)
	}

	var seen time.Time
	var stderr bytes.Buffer
	withBenchlock(benchlockActive(), &stderr, pipelineInputs{env: env, now: clock}, func(in pipelineInputs) answer {
		seen = in.now()
		if in.opened != nil {
			t.Error("a build without benchlock installs the hold-time hook")
		}
		return answer{}
	})

	if !seen.Equal(realNow()) {
		t.Fatalf("the pipeline ran with the clock at %v, want the real clock %v", seen, realNow())
	}

	if stderr.Len() != 0 {
		t.Fatalf("a build without benchlock wrote %q to stderr, want nothing", stderr.String())
	}
}

// TestTestNowMovesTheClock: in a benchlock build the clock starts at SECRUNA_TEST_NOW and advances with
// the real clock, so a hook can be placed just before a UTC midnight and cross it.
func TestTestNowMovesTheClock(t *testing.T) {
	t.Parallel()

	clk := &movingClock{t: realNow()}
	now, err := testClock(true, testNowEnv("2026-11-30T23:59:59.5Z"), clk.now)
	if err != nil {
		t.Fatalf("testClock: %v", err)
	}

	base := time.Date(2026, 11, 30, 23, 59, 59, 500_000_000, time.UTC)
	if got := now(); !got.Equal(base) {
		t.Fatalf("now() = %v, want %v", got, base)
	}

	clk.t = clk.t.Add(time.Second)
	if got := now(); !got.Equal(base.Add(time.Second)) || got.Day() != 1 {
		t.Fatalf("now() after one second = %v, want %v (the next day)", got, base.Add(time.Second))
	}
}

// TestTestNowAbsentKeepsTheClock: a benchlock build without the variable uses the real clock.
func TestTestNowAbsentKeepsTheClock(t *testing.T) {
	t.Parallel()

	now, err := testClock(true, testNowEnv(""), realNow)
	if err != nil || !now().Equal(realNow()) {
		t.Fatalf("testClock without the variable gave an error %v or a clock other than the real one", err)
	}
}

// TestTestNowUnparsableRefuses (S3): a value that is not RFC 3339 is refused through the failure path
// (input_invalid, which blocks); the hook never falls back to the real clock in silence.
func TestTestNowUnparsableRefuses(t *testing.T) {
	t.Parallel()

	for _, v := range []string{"tomorrow", "2026-11-30", "2026-11-30T25:00:00Z", "1764547199", strings.Repeat("9", 4096)} {
		if _, err := testClock(true, testNowEnv(v), realNow); err == nil {
			t.Errorf("testClock(%.20q) accepted the value", v)
		}

		var stderr bytes.Buffer
		out := withBenchlock(true, &stderr, pipelineInputs{env: testNowEnv(v), now: realNow}, func(pipelineInputs) answer {
			t.Errorf("the pipeline ran with SECRUNA_TEST_NOW=%.20q", v)
			return answer{}
		})

		if out.kind != FailureInputInvalid {
			t.Errorf("SECRUNA_TEST_NOW=%.20q: answer kind %q, want %q", v, out.kind, FailureInputInvalid)
		}

		if strings.Contains(stderr.String(), v[:min(len(v), 8)]) {
			t.Errorf("the refusal echoes the value: %q", stderr.String())
		}
	}
}

// TestBenchlockWritesHoldTimes: after the append the seam writes the log's hold times to stderr as
// one JSON line (§20.3); this build measures none, so the list is empty but present.
func TestBenchlockWritesHoldTimes(t *testing.T) {
	t.Parallel()

	home := privateDir(t)
	var stderr bytes.Buffer
	withBenchlock(true, &stderr, pipelineInputs{env: testNowEnv(""), now: realNow}, func(in pipelineInputs) answer {
		log, err := eventlog.Open(eventlog.Config{Home: home, ChainID: chainID(home), OS: runtime.GOOS, Version: "0.1.0-test", Now: in.now, NewID: func() string { return "evt_0000000000000000000000000a" }})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		in.opened(log)
		return answer{}
	})

	if got, want := stderr.String(), `{"lock_hold_ns":[]}`+"\n"; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
}

// fakeHolds is a log's hold-time accessor whose values the test sets; this unit-test build has no
// benchlock tag, so a real log measures nothing.
type fakeHolds struct {
	mu sync.Mutex
	d  []time.Duration
}

func (f *fakeHolds) Holds() []time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.d)
}

func (f *fakeHolds) add(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.d = append(f.d, d)
}

// TestBenchlockHoldValuesReachStderr: the hold times the log measured are the ones on the line, in
// order; a seam that dropped or replaced them fails here, not only in the benchmark run.
func TestBenchlockHoldValuesReachStderr(t *testing.T) {
	t.Parallel()

	src := &fakeHolds{d: []time.Duration{3 * time.Millisecond, 1500 * time.Microsecond}}
	var stderr bytes.Buffer
	withBenchlock(true, &stderr, pipelineInputs{env: testNowEnv(""), now: realNow}, func(in pipelineInputs) answer {
		in.opened(src)
		return answer{}
	})

	if got, want := stderr.String(), `{"lock_hold_ns":[3000000,1500000]}`+"\n"; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
}

// TestBenchlockMeasuresAppendsAfterTheAnswer: an append of the maintenance that runs after the answer
// (tamper, retention) reaches stderr on its own line once that work ends; work that appends nothing
// adds no line. A build without benchlock writes nothing either way.
func TestBenchlockMeasuresAppendsAfterTheAnswer(t *testing.T) {
	t.Parallel()

	for _, appends := range []bool{true, false} {
		src := &fakeHolds{d: []time.Duration{time.Millisecond}}
		ran := false
		var stderr bytes.Buffer
		out := withBenchlock(true, &stderr, pipelineInputs{env: testNowEnv(""), now: realNow}, func(in pipelineInputs) answer {
			in.opened(src)
			return answer{after: func() {
				ran = true
				if appends {
					src.add(2 * time.Millisecond)
				}
			}}
		})

		first := `{"lock_hold_ns":[1000000]}` + "\n"
		if stderr.String() != first {
			t.Fatalf("before the maintenance: stderr = %q, want %q", stderr.String(), first)
		}

		if out.after == nil {
			t.Fatal("the seam dropped the maintenance of the answer")
		}
		out.after()

		want := first
		if appends {
			want += `{"lock_hold_after_ns":[2000000]}` + "\n"
		}
		if !ran || stderr.String() != want {
			t.Fatalf("maintenance appends %v: ran %v, stderr = %q, want %q", appends, ran, stderr.String(), want)
		}
	}

	var stderr bytes.Buffer
	out := withBenchlock(false, &stderr, pipelineInputs{env: testNowEnv(""), now: realNow}, func(pipelineInputs) answer {
		return answer{after: func() {}}
	})
	out.after()
	if stderr.Len() != 0 {
		t.Fatalf("a build without benchlock wrote %q, want nothing", stderr.String())
	}
}

func envOf(vars map[string]string) func(string) string {
	return func(key string) string { return vars[key] }
}

// TestTearPauseReachesThePipeline: a benchlock build passes SECRUNA_TEST_TEAR_PAUSE to the log
// config; a build without the seam never does (§20.3 kill test).
func TestTearPauseReachesThePipeline(t *testing.T) {
	t.Parallel()

	env := envOf(map[string]string{tearPauseVar: "25ms"})
	for _, on := range []bool{true, false} {
		var got time.Duration
		var stderr bytes.Buffer
		withBenchlock(on, &stderr, pipelineInputs{env: env, now: realNow}, func(in pipelineInputs) answer {
			got = in.tearPause
			return answer{}
		})

		if want := map[bool]time.Duration{true: 25 * time.Millisecond}[on]; got != want {
			t.Errorf("benchlock %v: tear pause %v, want %v", on, got, want)
		}
	}
}

// TestTearPauseInvalidRefuses (S3): a value that is not a duration from 0 to 1s blocks through
// input_invalid; the pipeline does not run.
func TestTearPauseInvalidRefuses(t *testing.T) {
	t.Parallel()

	for _, v := range []string{"soon", "-1ms", "2s", "25"} {
		var stderr bytes.Buffer
		out := withBenchlock(true, &stderr, pipelineInputs{env: envOf(map[string]string{tearPauseVar: v}), now: realNow}, func(pipelineInputs) answer {
			t.Errorf("the pipeline ran with %s=%q", tearPauseVar, v)
			return answer{}
		})

		if out.kind != FailureInputInvalid {
			t.Errorf("%s=%q: answer kind %q, want %q", tearPauseVar, v, out.kind, FailureInputInvalid)
		}
	}
}

func TestBenchlockReportsSilentFailure(t *testing.T) {
	for _, on := range []bool{false, true} {
		var stderr bytes.Buffer
		out := withBenchlock(on, &stderr, pipelineInputs{env: testNowEnv(""), now: realNow, version: "0.0.0-test", newID: func() string { return "evt_00000000000000000000000001" }}, func(in pipelineInputs) answer {
			return runPipeline(t.Context(), Invocation{Home: privateDir(t), Client: "claude-code", Event: "PostToolUse"}, strings.NewReader("{"), in)
		})
		if out.kind != "" || out.code != 0 || out.stdout != "" || out.stderr != "" {
			t.Fatal("post hook changed its answer")
		}
		want := `{"hook_failure":"input_invalid"}`
		if got := strings.Contains(stderr.String(), want); got != on {
			t.Fatalf("benchlock=%t: stderr %q", on, stderr.String())
		}
	}
}

func TestBenchlockReportsAppendFailure(t *testing.T) {
	bin := pipelineBinary(t, "benchlock,testkeys")
	home := permissiveHome(t)
	_, stderr, _ := runHookEnv(t, bin, home, 1, map[string]string{"SECRUNA_TEST_FAULT": "log_not_writable"})
	if !strings.Contains(stderr, `{"hook_failure":"log_not_writable"}`) {
		t.Fatalf("missing append failure diagnostic: %q", stderr)
	}
}

// TestBenchlockReportsLockTimeoutCause: a hook that cannot take events/.lock within the budget
// names the cause lock_timeout on its failure line, so the benchmark tells a record lost to lock
// contention apart from one lost to a write error (NFR-3.5). The record is lost only when it cannot wait
// in events/pending either. An injected write fault names none.
func TestBenchlockReportsLockTimeoutCause(t *testing.T) {
	bin := pipelineBinary(t, "benchlock,testkeys")
	home := permissiveHome(t)
	if err := os.MkdirAll(filepath.Join(home, "events"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "events", "pending"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	held, err := fslock.Acquire(t.Context(), filepath.Join(home, "events", ".lock"), fslock.Options{})
	if err != nil {
		t.Fatal(err)
	}
	_, stderr, _ := runHookEnv(t, bin, home, 1, nil)
	if err := held.Release(); err != nil {
		t.Fatal(err)
	}
	if want := `{"cause":"lock_timeout","hook_failure":"log_not_writable"}`; !strings.Contains(stderr, want) {
		t.Fatalf("held log lock: stderr %q, want %s", stderr, want)
	}
	_, stderr, _ = runHookEnv(t, bin, permissiveHome(t), 1, map[string]string{"SECRUNA_TEST_FAULT": "log_not_writable"})
	if strings.Contains(stderr, `"cause"`) {
		t.Fatalf("an injected write fault named a cause: %q", stderr)
	}
}

// TestBenchlockCauseOnlyForLogFailure: the seam attaches lock_timeout only when the reported kind
// is log_not_writable; a lock timeout behind another reported kind names no cause.
func TestBenchlockCauseOnlyForLogFailure(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		kind FailureKind
		want string
	}{
		{FailureLogNotWritable, `{"cause":"lock_timeout","hook_failure":"log_not_writable"}`},
		{FailureStateUnreadable, `{"hook_failure":"state_unreadable"}`},
	} {
		var stderr bytes.Buffer
		withBenchlock(true, &stderr, pipelineInputs{env: testNowEnv(""), now: realNow}, func(in pipelineInputs) answer {
			in.lockTimeout()
			in.failed(tc.kind)
			return answer{}
		})
		if line, _, _ := strings.Cut(stderr.String(), "\n"); line != tc.want {
			t.Errorf("%s: first line %q, want %s", tc.kind, line, tc.want)
		}
	}
}
