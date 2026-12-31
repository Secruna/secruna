// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/schema"
)

const testChainID = "0190f3a2-7b1c-7d4e-8f00-0123456789ab"

func testMidnight() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) }

// fakeAppend stands in for one hook process: it appends one record to home's log with the clock at
// now, the way the hook does with SECRUNA_TEST_NOW; id is the record's tool_use_id ("" for none).
func fakeAppend(ctx context.Context, home string, now time.Time, n int64, code, id string) error {
	l, err := eventlog.Open(eventlog.Config{
		Home: home, ChainID: testChainID, OS: "linux", Version: "0.1.0-test",
		Now: func() time.Time { return now }, NewID: func() string { return fmt.Sprintf("evt_%026d", n) },
		// These tests judge the report of a run, not the lock's wait: the design's 500 ms budget
		// dropped appends of a loaded -race run (call 44 of a record lost, 28.12), so the fake hook
		// waits like a real one with its deadline ahead (NFR-3.5, eventlog.Config.LockBudget).
		LockBudget: func() time.Duration { return fakeLockBudget },
	})
	if err != nil {
		return err
	}

	rec, err := event.NewError(event.Envelope{ID: fmt.Sprintf("evt_%026d", n), TS: now, Version: "0.1.0-test"}, schema.EventError{Code: code})
	if err != nil {
		return err
	}

	rec.ToolUseID = id

	return l.Append(ctx, rec)
}

// fakeLockBudget is the longest lock wait of a fake hook's append; far above any hold of a loaded run.
const fakeLockBudget = 30 * time.Second

// testConcurrency is a small run on an in-process log: 4 workers × 25 calls across testMidnight().
func testConcurrency(t *testing.T, hold func(n int) []time.Duration, skip int) concurrencyConfig {
	t.Helper()

	home := t.TempDir()
	var ids atomic.Int64

	return concurrencyConfig{
		Workers: 4, Calls: 25, Midnight: testMidnight(), Step: time.Second, Home: home,
		Spawn: func(ctx context.Context, c hookCall) ([]time.Duration, error) {
			if c.N == skip {
				return hold(c.N), nil // a lost record: the hook answered but wrote nothing
			}
			if err := fakeAppend(ctx, home, c.Now, ids.Add(1), "bench."+strings.ToLower(c.Event), benchID(c.N)); err != nil {
				return nil, err
			}
			return hold(c.N), nil
		},
		Verify: verifyInProcess(home),
	}
}

// verifyInProcess is the check behind "guard log --verify" without a process; the end-to-end tests
// run the command itself.
func verifyInProcess(home string) func(context.Context) (string, int, error) {
	return func(ctx context.Context) (string, int, error) {
		rep, err := eventlog.Verify(ctx, home)
		return rep.String(), rep.ExitCode(), err
	}
}

func oneMS(int) []time.Duration { return []time.Duration{time.Millisecond} }

// benchID is the tool_use_id of call n as hookPayload writes it.
func benchID(n int) string { return fmt.Sprintf("toolu_bench_%07d", n) }

// alsoAppend makes call `at` append a second record, with tool_use_id id, after its own.
func alsoAppend(at int, id string) func(*testing.T, *concurrencyConfig) {
	return func(_ *testing.T, c *concurrencyConfig) {
		spawn := c.Spawn
		c.Spawn = func(ctx context.Context, call hookCall) ([]time.Duration, error) {
			h, err := spawn(ctx, call)
			if err != nil || call.N != at {
				return h, err
			}
			return append(h, time.Millisecond), fakeAppend(ctx, c.Home, call.Now, int64(1_000_000+at), "bench.extra", id)
		}
	}
}

func TestConcurrencyPassesOnAnIntactLogAcrossMidnight(t *testing.T) {
	t.Parallel()

	cfg := testConcurrency(t, oneMS, -1)
	rep, err := runConcurrency(t.Context(), cfg)
	if err != nil {
		t.Fatalf("runConcurrency: %v", err)
	}

	if v := concurrencyViolations(rep); len(v) != 0 {
		t.Fatalf("violations on an intact run: %q", v)
	}

	if rep.Records != 100 || rep.DuplicateSeq != 0 || len(rep.Files) != 2 || rep.Hold.N != 100 {
		t.Fatalf("report = %+v, want 100 records, no duplicate, two daily files, 100 hold times", rep)
	}

	if a, b := rep.Files[0], rep.Files[1]; a.Name != "2026-11-30.jsonl" || b.Name != "2026-12-01.jsonl" || b.First != a.Last+1 {
		t.Fatalf("daily files %+v, want 2026-11-30 then 2026-12-01 with consecutive seq", rep.Files)
	}

	if !strings.HasPrefix(rep.Verify, "chain intact") || rep.VerifyExit != 0 {
		t.Fatalf("verify = %q exit %d, want chain intact, exit 0", rep.Verify, rep.VerifyExit)
	}
}

// TestConcurrencyNegativeControls is the test of the test (§9.5): each deliberately broken run must
// produce the violation that names its fault.
func TestConcurrencyNegativeControls(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		hold   func(int) []time.Duration
		skip   int
		mod    func(t *testing.T, cfg *concurrencyConfig)
		after  func(t *testing.T, home string)
		expect string
	}{
		{name: "a record lost", hold: oneMS, skip: 7, expect: "99 records, want 100"},
		{name: "a duplicate seq", hold: oneMS, skip: -1, after: duplicateLastLine, expect: "duplicate seq"},
		{name: "no midnight", hold: oneMS, skip: -1, mod: func(_ *testing.T, c *concurrencyConfig) {
			c.Step = time.Nanosecond
			c.Midnight = testMidnight().Add(time.Hour)
		}, expect: "1 daily file"},
		{name: "hold p99 above 20 ms", hold: func(int) []time.Duration { return []time.Duration{21 * time.Millisecond} }, skip: -1, expect: "lock hold p99 "},
		// 100 holds: the nearest-rank p99.9 is the largest one, while p99 stays at 1 ms.
		{name: "hold p99.9 above 100 ms", hold: func(n int) []time.Duration {
			if n == 50 {
				return []time.Duration{101 * time.Millisecond}
			}
			return []time.Duration{time.Millisecond}
		}, skip: -1, expect: "lock hold p99.9"},
		{name: "no hold times (not a benchlock build)", hold: func(int) []time.Duration { return nil }, skip: -1, expect: "hold times of 0 appends"},
		{name: "a hook without a hold line", hold: oneMS, skip: -1, mod: func(_ *testing.T, c *concurrencyConfig) {
			spawn := c.Spawn
			c.Spawn = func(ctx context.Context, call hookCall) ([]time.Duration, error) {
				h, err := spawn(ctx, call)
				if call.N == 40 {
					return nil, errNoHoldLine
				}
				return h, err
			}
		}, expect: "1 hooks wrote no lock hold line"},
		// The totals hold (100 records, 100 hold times) while one call lost its record (§20.3).
		{name: "a lost record hidden by a second record of another call", hold: oneMS, skip: 7, mod: alsoAppend(8, benchID(8)), expect: "1 calls without a record (first: call 7)"},
		{name: "a lost record hidden by a record of no call", hold: oneMS, skip: 7, mod: alsoAppend(8, ""), expect: "1 records of no benchmark call"},
		{name: "a seq gap inside a daily file", hold: oneMS, skip: -1, after: dropSecondLine, expect: "seq gap after seq 1"},
		{name: "an append without its hold time", hold: func(n int) []time.Duration {
			if n == 9 {
				return nil
			}
			return []time.Duration{time.Millisecond}
		}, skip: -1, expect: "hold times of 99 appends, want one per record (100)"},
		{name: "verify fails", hold: oneMS, skip: -1, mod: func(_ *testing.T, c *concurrencyConfig) {
			c.Verify = func(context.Context) (string, int, error) { return "chain broken at seq 3: hash_mismatch", 1, nil }
		}, expect: "guard log --verify"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cfg := testConcurrency(t, tc.hold, tc.skip)
			if tc.mod != nil {
				tc.mod(t, &cfg)
			}

			rep, err := runConcurrency(t.Context(), cfg)
			if err != nil {
				t.Fatalf("runConcurrency: %v", err)
			}

			if tc.after != nil { // break the log after the run, then read and verify it again
				tc.after(t, cfg.Home)
				if rep.logScan, err = scanLog(cfg.Home); err != nil {
					t.Fatalf("scanLog: %v", err)
				}
				if rep.Verify, rep.VerifyExit, err = cfg.Verify(t.Context()); err != nil {
					t.Fatalf("verify: %v", err)
				}
			}

			v := concurrencyViolations(rep)
			if !strings.Contains(strings.Join(v, "\n"), tc.expect) {
				t.Fatalf("violations %q do not name %q", v, tc.expect)
			}
		})
	}
}

// dropSecondLine removes the second record of the oldest daily file: a hole in seq inside one file.
func dropSecondLine(t *testing.T, home string) {
	t.Helper()

	files, err := filepath.Glob(filepath.Join(home, "events", "*.jsonl"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no daily file: %v", err)
	}

	raw, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatalf("read: %v", err)
	}

	lines := bytes.SplitAfter(raw, []byte("\n"))
	raw = bytes.Join(append(lines[:1:1], lines[2:]...), nil)
	if err := os.WriteFile(files[0], raw, 0o600); err != nil { //nolint:gosec // G703: a daily file of the test's own temporary log
		t.Fatalf("write: %v", err)
	}
}

// duplicateLastLine appends a copy of the last line of the newest daily file: a second record with the
// same seq, as two writers without the lock would leave.
func duplicateLastLine(t *testing.T, home string) {
	t.Helper()

	files, err := filepath.Glob(filepath.Join(home, "events", "*.jsonl"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no daily file: %v", err)
	}

	newest := files[len(files)-1]
	raw, err := os.ReadFile(newest)
	if err != nil {
		t.Fatalf("read: %v", err)
	}

	lines := bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n"))
	raw = append(raw, append(lines[len(lines)-1], '\n')...)
	if err := os.WriteFile(newest, raw, 0o600); err != nil { //nolint:gosec // G703: a daily file of the test's own temporary log
		t.Fatalf("write: %v", err)
	}
}

func TestConcurrencyStopsAtTheFirstSpawnError(t *testing.T) {
	t.Parallel()

	cfg := testConcurrency(t, oneMS, -1)
	cfg.Spawn = func(context.Context, hookCall) ([]time.Duration, error) { return nil, os.ErrDeadlineExceeded }
	if _, err := runConcurrency(t.Context(), cfg); err == nil {
		t.Fatal("runConcurrency succeeded although every hook failed")
	}
}

func TestScheduleSpansMidnightWithAMixOfEvents(t *testing.T) {
	t.Parallel()

	cfg := concurrencyConfig{Workers: 16, Calls: 1000, Midnight: testMidnight(), Step: 10 * time.Millisecond}
	first, last := cfg.call(0), cfg.call(15999)
	if !first.Now.Before(testMidnight()) || last.Now.Before(testMidnight()) {
		t.Fatalf("calls run from %v to %v, want across %v", first.Now, last.Now, testMidnight())
	}

	events := map[string]int{}
	ids := map[string]bool{}
	for n := range 16000 {
		c := cfg.call(n)
		events[c.Event]++

		var p struct {
			Event     string `json:"hook_event_name"`
			ToolUseID string `json:"tool_use_id"`
		}
		if err := json.Unmarshal(c.Payload, &p); err != nil || p.Event != c.Event || ids[p.ToolUseID] {
			t.Fatalf("call %d: payload %s (event %q, error %v): want a unique tool_use_id of event %s", n, c.Payload, p.Event, err, c.Event)
		}
		ids[p.ToolUseID] = true
	}

	if events["PreToolUse"] == 0 || events["PostToolUse"] == 0 || events["PreToolUse"]+events["PostToolUse"] != 16000 {
		t.Fatalf("events %v, want decisions and outcomes only, both present", events)
	}
}

func TestParseHolds(t *testing.T) {
	t.Parallel()

	ok, err := parseHolds([]byte("some answer\n{\"lock_hold_ns\":[1200,3400]}\n"))
	if err != nil || len(ok) != 2 || ok[0] != 1200 || ok[1] != 3400 {
		t.Fatalf("parseHolds = %v, %v; want [1.2µs 3.4µs]", ok, err)
	}

	// The appends after the answer (maintenance) come on their own line and count too.
	ok, err = parseHolds([]byte(`{"lock_hold_ns":[1200]}` + "\n" + `{"lock_hold_after_ns":[3400,5600]}` + "\n"))
	if err != nil || len(ok) != 3 || ok[0] != 1200 || ok[1] != 3400 || ok[2] != 5600 {
		t.Fatalf("parseHolds with an after line = %v, %v; want [1.2µs 3.4µs 5.6µs]", ok, err)
	}

	for _, bad := range []string{
		"",
		"no line here\n",
		`{"lock_hold_ns":"x"}`,
		`{"lock_hold_ns":[-1]}`,
		`{"lock_hold_ns":[0]}`,
		`{"lock_hold_ns":[99000000000]}`,
		`{"lock_hold_ns":[1]}` + "\n" + `{"lock_hold_ns":[1]}`,
		`{"lock_hold_ns":[` + strings.Repeat("1,", 100) + `1]}`,
		`{"lock_hold_after_ns":[1]}`,
		`{"lock_hold_ns":[1]}` + "\n" + `{"lock_hold_after_ns":[1]}` + "\n" + `{"lock_hold_after_ns":[1]}`,
		`{"lock_hold_ns":[1]}` + "\n" + `{"lock_hold_after_ns":[0]}`,
	} {
		if got, err := parseHolds([]byte(bad)); err == nil {
			t.Errorf("parseHolds(%.40q) = %v, want an error", bad, got)
		}
	}
}

func TestConcurrencyFlagsOutOfRangeAreUsageErrors(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{
		{"--workers", "0"},
		{"--calls", "0"},
		{"--workers", "1000"},
		{"--calls", "1000000"},
		{"--midnight", "tomorrow"},
		{"extra"},
	} {
		var stdout, stderr bytes.Buffer
		if code := concurrencyCmd(t.Context(), args, &stdout, &stderr); code != exitUsage {
			t.Errorf("concurrency %q: exit %d, want %d", args, code, exitUsage)
		}
	}
}

// TestVerifyLogRunsTheCommand: the verdict of a run comes from "secruna guard log --verify" of the
// binary under test: intact is exit 0, a broken chain exit 1 with its position, and a log or a
// binary that cannot be read is an error, never a verdict.
func TestVerifyLogRunsTheCommand(t *testing.T) {
	t.Parallel()

	bin, home := benchBinary(t), t.TempDir()
	for n := range int64(3) {
		if err := fakeAppend(t.Context(), home, testMidnight(), n+1, "bench.verify", ""); err != nil {
			t.Fatal(err)
		}
	}

	line, code, err := verifyLog(bin, home)(t.Context())
	if err != nil || code != 0 || !strings.HasPrefix(line, "chain intact · 3 records") || strings.Contains(line, "\n") {
		t.Fatalf("intact log: %q exit %d, %v", line, code, err)
	}

	dropSecondLine(t, home)
	line, code, err = verifyLog(bin, home)(t.Context())
	if err != nil || code != 1 || !strings.HasPrefix(line, "chain broken at seq 2") {
		t.Fatalf("log without its second record: %q exit %d, %v", line, code, err)
	}

	if err := os.WriteFile(filepath.Join(home, "state", "chain-anchor.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if line, code, err = verifyLog(bin, home)(t.Context()); err == nil {
		t.Fatalf("unreadable anchor: %q exit %d, want an error", line, code)
	}

	if line, code, err = verifyLog(filepath.Join(home, "absent"), home)(t.Context()); err == nil {
		t.Fatalf("absent binary: %q exit %d, want an error", line, code)
	}
}

// TestRepoRoot: the hook build finds the repository from a directory below it and refuses to guess
// outside of it.
func TestRepoRoot(t *testing.T) {
	t.Parallel()

	want, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{".", "testdata", filepath.Join("..", "..")} {
		if got, err := repoRoot(dir); err != nil || got != want {
			t.Errorf("repoRoot(%s) = %q, %v; want %q", dir, got, err, want)
		}
	}
	if got, err := repoRoot(t.TempDir()); err == nil {
		t.Errorf("repoRoot outside the repository = %q, want an error", got)
	}
}

// TestBuildHookTimesOut: a build that does not end within its limit is an error that says so.
func TestBuildHookTimesOut(t *testing.T) {
	t.Parallel()

	var stderr bytes.Buffer
	if bin, err := buildHook(t.Context(), t.TempDir(), time.Nanosecond, &stderr); err == nil || !strings.Contains(err.Error(), "within 1ns") {
		t.Fatalf("buildHook = %q, %v; want the time limit named", bin, err)
	}
}
