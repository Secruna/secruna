// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func killDay() time.Time { return time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC) }

// tearTail stands in for a hook killed during its write: it leaves the first half of a record line,
// without its newline, at the end of the newest daily file, behind the head.
func tearTail(t *testing.T, home string) {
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
	last := lines[len(lines)-1]

	f, err := os.OpenFile(newest, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = f.Close() }()

	if _, err := f.Write(last[:len(last)/2]); err != nil {
		t.Fatalf("write: %v", err)
	}
}

// testKill is a kill run on an in-process log: every third attempt is "killed" during its write.
func testKill(t *testing.T, kills int) killConfig {
	t.Helper()

	home := t.TempDir()
	var ids atomic.Int64

	return killConfig{
		Kills: kills, Workers: 1, MaxDelay: 30 * time.Millisecond, Seed: 1, Home: home,
		Spawn: func(ctx context.Context, n int, _ time.Duration) (hookEnd, error) {
			if err := fakeAppend(ctx, home, killDay(), ids.Add(1), "bench.kill", benchID(n)); err != nil {
				return hookEnd{}, err
			}
			if n%3 != 0 {
				return hookEnd{Acked: true}, nil // the hook finished before its kill
			}
			tearTail(t, home)
			return hookEnd{Killed: true}, nil
		},
		AfterTear: func(ctx context.Context) error {
			return fakeAppend(ctx, home, killDay(), ids.Add(1), "bench.after", benchID(afterTearCall))
		},
		Final: func(ctx context.Context) error {
			return fakeAppend(ctx, home, killDay(), ids.Add(1), "bench.final", benchID(finalCall)) // runs recovery under the lock
		},
		Verify: verifyInProcess(home),
	}
}

func TestKillRecoveryLeavesAVerifyingChain(t *testing.T) {
	t.Parallel()

	rep, err := runKill(t.Context(), testKill(t, 20))
	if err != nil {
		t.Fatalf("runKill: %v", err)
	}

	if v := killViolations(rep, 20); len(v) != 0 {
		t.Fatalf("violations: %q (report %+v)", v, rep)
	}

	if rep.Kills < 20 || rep.TornTails == 0 || rep.VerifyExit != 0 || !strings.HasPrefix(rep.Verify, "chain intact") {
		t.Fatalf("report %+v: want at least 20 kills, recovered torn tails, chain intact", rep)
	}
}

// TestKillNegativeControls is the test of the test (§9.5).
func TestKillNegativeControls(t *testing.T) {
	t.Parallel()

	t.Run("kills without a torn tail", func(t *testing.T) {
		t.Parallel()

		rep := killReport{Kills: 200, logScan: logScan{Records: 20}, Verify: "chain intact · 20 records"}
		if v := killViolations(rep, 200); !strings.Contains(strings.Join(v, "\n"), "no torn tail recovered") {
			t.Fatalf("kills without crash recovery passed: %q", v)
		}
	})

	t.Run("no recovery after the last kill", func(t *testing.T) {
		t.Parallel()

		cfg := testKill(t, 20)
		cfg.Final = func(context.Context) error { return nil }
		// The verifier runs before the log is read; reading the torn line then fails closed.
		rep, err := runKill(t.Context(), cfg)
		if rep.VerifyExit == 0 || !strings.Contains(rep.Verify, "torn_tail") {
			t.Fatalf("a torn tail left without recovery verified: %q exit %d", rep.Verify, rep.VerifyExit)
		}
		if v := killViolations(rep, 20); err == nil && !strings.Contains(strings.Join(v, "\n"), "guard log --verify") {
			t.Fatalf("a torn tail left without recovery passed: violations %q", v)
		}
	})

	t.Run("too few kills", func(t *testing.T) {
		t.Parallel()

		rep := killReport{Kills: 199, Verify: "chain intact · 5 records · head 0a1b2c3d", VerifyExit: 0}
		if v := killViolations(rep, 200); !strings.Contains(strings.Join(v, "\n"), "199 kills") {
			t.Fatalf("199 kills passed a run that wants 200: %q", v)
		}
	})

	t.Run("every timed hook killed before its write", func(t *testing.T) {
		t.Parallel()

		// The tear, the hook after it and the final hook always write; they do not count.
		cfg := testKill(t, 5)
		home := cfg.Home
		cfg.Tear = func(ctx context.Context) (bool, error) {
			err := fakeAppend(ctx, home, killDay(), 3000, "bench.tear", benchID(tearCall))
			if err == nil {
				tearTail(t, home)
			}
			return true, err
		}
		cfg.Spawn = func(context.Context, int, time.Duration) (hookEnd, error) { return hookEnd{Killed: true}, nil }
		rep, err := runKill(t.Context(), cfg)
		if err != nil {
			t.Fatalf("runKill: %v", err)
		}
		if v := killViolations(rep, 5); !strings.Contains(strings.Join(v, "\n"), "no hook wrote") {
			t.Fatalf("a run whose kills never met a write passed: %q", v)
		}
	})

	t.Run("the record of a finished hook lost", func(t *testing.T) {
		t.Parallel()

		cfg := testKill(t, 5)
		spawn := cfg.Spawn
		cfg.Spawn = func(ctx context.Context, n int, after time.Duration) (hookEnd, error) {
			if n == 4 {
				return hookEnd{Acked: true}, nil // it reported an append that the log does not hold
			}
			return spawn(ctx, n, after)
		}
		rep, err := runKill(t.Context(), cfg)
		if err != nil {
			t.Fatalf("runKill: %v", err)
		}
		if v := killViolations(rep, 5); !strings.Contains(strings.Join(v, "\n"), "1 finished hooks without their record (first: call 4)") {
			t.Fatalf("a lost record passed: %q", v)
		}
	})

	t.Run("a hook recorded twice", func(t *testing.T) {
		t.Parallel()

		cfg := testKill(t, 5)
		home, spawn := cfg.Home, cfg.Spawn
		cfg.Spawn = func(ctx context.Context, n int, after time.Duration) (hookEnd, error) {
			if n == 4 {
				if err := fakeAppend(ctx, home, killDay(), 4000, "bench.twice", benchID(n)); err != nil {
					return hookEnd{}, err
				}
			}
			return spawn(ctx, n, after)
		}
		rep, err := runKill(t.Context(), cfg)
		if err != nil {
			t.Fatalf("runKill: %v", err)
		}
		if v := killViolations(rep, 5); !strings.Contains(strings.Join(v, "\n"), "1 hooks with more than one record") {
			t.Fatalf("a repeated record passed: %q", v)
		}
	})

	t.Run("no hook is ever killed", func(t *testing.T) {
		t.Parallel()

		cfg := testKill(t, 5)
		cfg.Spawn = func(context.Context, int, time.Duration) (hookEnd, error) { return hookEnd{}, nil }
		if _, err := runKill(t.Context(), cfg); err == nil {
			t.Fatal("runKill succeeded with no kill at all")
		}
	})
}

// TestKillTearRunsAloneFirst: the deterministic tear runs once, before any worker hook, its kill
// counts, and a later append recovers its torn tail even when no timed kill lands in a write.
func TestKillTearRunsAloneFirst(t *testing.T) {
	t.Parallel()

	cfg := testKill(t, 5)
	home := cfg.Home
	var ids atomic.Int64
	ids.Store(1000)

	var tears, spawnsBeforeTear atomic.Int64
	cfg.Spawn = func(ctx context.Context, n int, _ time.Duration) (hookEnd, error) {
		if tears.Load() == 0 {
			spawnsBeforeTear.Add(1)
		}
		return hookEnd{Killed: true}, fakeAppend(ctx, home, killDay(), ids.Add(1), "bench.kill", benchID(n)) // killed after its write: no tear
	}
	cfg.Tear = func(ctx context.Context) (bool, error) {
		tears.Add(1)
		if err := fakeAppend(ctx, home, killDay(), ids.Add(1), "bench.tear", ""); err != nil {
			return false, err
		}
		tearTail(t, home)
		return true, nil
	}

	rep, err := runKill(t.Context(), cfg)
	if err != nil {
		t.Fatalf("runKill: %v", err)
	}

	if tears.Load() != 1 || spawnsBeforeTear.Load() != 0 {
		t.Fatalf("tear ran %d times, %d hooks before it; want once, first", tears.Load(), spawnsBeforeTear.Load())
	}

	if v := killViolations(rep, 5); len(v) != 0 || rep.TornTails < 1 {
		t.Fatalf("violations %q, report %+v: want the tear recovered", v, rep)
	}
}

func TestKillTearErrorFailsTheRun(t *testing.T) {
	t.Parallel()

	cfg := testKill(t, 5)
	cfg.Tear = func(context.Context) (bool, error) { return false, os.ErrDeadlineExceeded }
	if _, err := runKill(t.Context(), cfg); err == nil {
		t.Fatal("runKill succeeded after the tear failed")
	}

	cfg = testKill(t, 5)
	cfg.Tear = func(context.Context) (bool, error) { return false, nil } // the hook ended first
	if _, err := runKill(t.Context(), cfg); err == nil || !strings.Contains(err.Error(), "the tear") {
		t.Fatalf("runKill = %v after a tear whose hook was not killed, want a tear error", err)
	}
}

// dropTornTail stands in for a hook killed inside its own recovery, after the truncation of the
// torn line and before its log.torn_tail record: the torn bytes go and nothing records them.
func dropTornTail(t *testing.T, home string) {
	t.Helper()

	files, err := filepath.Glob(filepath.Join(home, "events", "*.jsonl"))
	if err != nil || len(files) == 0 {
		return
	}

	newest := files[len(files)-1]
	raw, err := os.ReadFile(newest)
	if err != nil {
		t.Fatalf("read: %v", err)
	}

	if err := os.Truncate(newest, int64(bytes.LastIndexByte(raw, '\n')+1)); err != nil {
		t.Fatalf("truncate: %v", err)
	}
}

// TestKillTearIsRecoveredBeforeTimedKills: the tear's torn tail is recovered by a hook that runs to
// its end before the timed kills, so a timed kill inside a later recovery cannot remove the only
// torn tail of the run (macOS runner, v0.1.7-rc.1: "torn tails recovered 0").
func TestKillTearIsRecoveredBeforeTimedKills(t *testing.T) {
	t.Parallel()

	cfg := testKill(t, 5)
	home := cfg.Home
	var ids atomic.Int64
	ids.Store(2000)

	cfg.Tear = func(ctx context.Context) (bool, error) {
		if err := fakeAppend(ctx, home, killDay(), ids.Add(1), "bench.tear", ""); err != nil {
			return false, err
		}
		tearTail(t, home)
		return true, nil
	}
	cfg.Spawn = func(context.Context, int, time.Duration) (hookEnd, error) {
		dropTornTail(t, home) // every timed hook dies inside its recovery
		return hookEnd{Killed: true}, nil
	}

	rep, err := runKill(t.Context(), cfg)
	if err != nil {
		t.Fatalf("runKill: %v", err)
	}

	if rep.TornTails < 1 || rep.VerifyExit != 0 {
		t.Fatalf("report %+v: want the tear recovered before the timed kills and an intact chain", rep)
	}
}

// TestKillCallNumbersAreDistinct: the hooks outside the timed kills never share a tool_use_id with
// each other or with a timed hook (0, 1, …); a shared one is answered from the dedup record without
// an append, and the tear then never tears (v0.1.7-rc.1, macOS runner).
func TestKillCallNumbersAreDistinct(t *testing.T) {
	t.Parallel()

	calls := []int{finalCall, tearCall, afterTearCall}
	for n := range calibrationHooks {
		calls = append(calls, calibrationCall-n)
	}

	seen := map[string]bool{}
	for _, n := range calls {
		if n >= 0 {
			t.Errorf("call %d is a number of the timed hooks", n)
		}
		if id := toolUseID(n); seen[id] {
			t.Errorf("tool_use_id %s is used twice", id)
		} else {
			seen[id] = true
		}
	}
}

// TestTornTailSeen: only a newest daily file that ends inside a line is a write in progress.
func TestTornTailSeen(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	if tornTailSeen(home) {
		t.Fatal("no events directory: torn tail seen")
	}

	dir := filepath.Join(home, "events")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	write := func(name, s string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name, older, newest string
		want                bool
	}{
		{"empty newest file", "{}\n{\"seq", "", false},
		{"complete lines", "{}\n", "{}\n{}\n", false},
		{"half a line", "{}\n", "{}\n{\"seq\":", true},
		{"torn only in an older file", "{\"seq\":", "{}\n", false},
	} {
		write("2026-11-29.jsonl", tc.older)
		write("2026-11-30.jsonl", tc.newest)
		write("notes.txt", "x") // not a daily file
		if got := tornTailSeen(home); got != tc.want {
			t.Errorf("%s: tornTailSeen = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestKillDelaysAreDeterministicAndBounded(t *testing.T) {
	t.Parallel()

	cfg := killConfig{MaxDelay: 30 * time.Millisecond, Seed: 7}
	distinct := map[time.Duration]bool{}
	for n := range 100 {
		d := cfg.delay(n)
		if d < 0 || d >= cfg.MaxDelay || d != cfg.delay(n) {
			t.Fatalf("delay(%d) = %v, want a repeatable value in [0, %v)", n, d, cfg.MaxDelay)
		}
		distinct[d] = true
	}

	if len(distinct) < 50 {
		t.Fatalf("%d distinct delays of 100, want them spread", len(distinct))
	}
}

func TestKillFlagsOutOfRangeAreUsageErrors(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{{"--kills", "0"}, {"--kills", "100000"}, {"--workers", "0"}, {"--max-delay", "-1s"}, {"--max-delay", "11s"}, {"--tear-pause", "-1ms"}, {"--tear-pause", "2s"}, {"extra"}} {
		var stdout, stderr bytes.Buffer
		if code := killCmd(t.Context(), args, &stdout, &stderr); code != exitUsage {
			t.Errorf("kill %q: exit %d, want %d", args, code, exitUsage)
		}
	}
}

// TestTearEnv: the kill test asks a benchlock hook to split its write; no pause asks for nothing.
func TestTearEnv(t *testing.T) {
	t.Parallel()

	if got := tearEnv(0); len(got) != 0 {
		t.Errorf("tearEnv(0) = %q, want none", got)
	}

	if got := tearEnv(25 * time.Millisecond); len(got) != 1 || got[0] != "SECRUNA_TEST_TEAR_PAUSE=25ms" {
		t.Errorf("tearEnv(25ms) = %q", got)
	}
}

// benchBinary builds secruna with the bench tags.
func benchBinary(t *testing.T) string {
	t.Helper()

	bin, goTool := filepath.Join(t.TempDir(), "secruna"), "../go"
	if runtime.GOOS == "windows" {
		bin, goTool = bin+".exe", "go"
	}

	build := exec.CommandContext(t.Context(), goTool, "build", "-tags="+hookBuildTags, "-o", bin, "../../cmd/secruna")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, out)
	}

	return bin
}

// TestKillEndToEnd runs the real benchlock hook binary under SIGKILL and proves that default
// split-write settings recover at least one torn tail and leave an intact chain (§8.6, §20.3).
func TestKillEndToEnd(t *testing.T) {
	t.Parallel()

	bin := benchBinary(t)

	var stdout, stderr bytes.Buffer
	if code := killCmd(t.Context(), []string{"--binary", bin, "--kills", "40", "--workers", "4"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("kill exited %d\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
	}

	out := stdout.String()
	t.Log("\n" + out)
	if !strings.Contains(out, "chain intact") || strings.Contains(out, "torn tails recovered 0") || !strings.Contains(out, "\npass\n") {
		t.Fatalf("unexpected kill output:\n%s", out)
	}
}
