// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Limits of the kill test (guard-runtime §20.3, §8.6).
const (
	maxKills         = 10000
	attemptsPerKill  = 50 // a run that kills too rarely stops instead of spinning
	defaultTearPause = 50 * time.Millisecond
	maxTearPause     = time.Second
	tearWait         = 30 * time.Second // the deterministic tear gives up on a hook that runs longer
	calibrationHooks = 5                // hooks timed to pick the kill delays when --max-delay is 0
)

// Call numbers (tool_use_id) of the hooks outside the timed kills, which use 0, 1, 2, … Each hook
// needs its own: a hook answers a repeated tool_use_id and event within 10 s from its dedup record
// without appending, so a reused number would neither tear nor recover anything.
const (
	finalCall       = -1 // the hook after the last kill
	calibrationCall = -2 // the calibration hooks: -2, -3, … down to -2-(calibrationHooks-1)
	tearCall        = -10
	afterTearCall   = -11
)

// hookEnd is how one hook of the run ended: by the signal, or by itself after it reported an append
// and no failure. Neither: it ended by itself and reported a failure or no append.
type hookEnd struct{ Killed, Acked bool }

// killConfig is everything runKill needs; the processes and the verifier are injected.
type killConfig struct {
	Kills, Workers int
	MaxDelay       time.Duration // each hook is killed after a delay in [0, MaxDelay)
	Seed           uint64
	Home           string
	// Spawn starts hook n and sends it SIGKILL after the delay.
	Spawn func(ctx context.Context, n int, after time.Duration) (hookEnd, error)
	// Tear, if set, runs one hook alone before the workers and kills it inside its split write, so
	// that the run recovers at least one torn tail whatever the timing of the other kills.
	Tear func(ctx context.Context) (killed bool, err error)
	// AfterTear runs one hook to its end right after the tear, so that the tear's torn tail is
	// recovered (§8.6) before any timed kill; it is set when Tear is.
	AfterTear func(ctx context.Context) error
	// Final runs one hook to its end: its append runs the recovery of §8.6 after the last kill.
	Final func(ctx context.Context) error
	// Flush appends the records that still wait for the lock; nil: none can.
	Flush  func(ctx context.Context) ([]time.Duration, error)
	Verify func(ctx context.Context) (line string, code int, err error)
}

// delay is the kill delay of attempt n: deterministic for a seed (SHA-256 of seed and n, not
// math/rand, which SEC-6 forbids outside tests).
func (c killConfig) delay(n int) time.Duration {
	sum := sha256.Sum256(fmt.Appendf(nil, "%d/%d", c.Seed, n))

	return time.Duration(binary.BigEndian.Uint64(sum[:8]) % uint64(c.MaxDelay)) //nolint:gosec // G115: MaxDelay > 0, the result is below it
}

// killReport is the outcome of one kill run.
type killReport struct {
	Kills, Attempts int
	Tears           int   // 1 when the deterministic tear ran: one torn tail is not of a timed hook
	Acked           []int // calls whose hook ended by itself and reported its append
	logScan
	Verify     string
	VerifyExit int
}

// runKill spawns hooks on Workers goroutines and kills each after its delay until Kills of them died
// by the signal, then runs Final and reads and verifies the log.
func runKill(ctx context.Context, cfg killConfig) (killReport, error) {
	var rep killReport

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		kills, attempts, next atomic.Int64
		mu                    sync.Mutex
		firstErr              error
		wg                    sync.WaitGroup
	)

	limit := int64(cfg.Kills * attemptsPerKill)

	if cfg.Tear != nil { // alone: the only hook that can be inside a write is the one it kills
		attempts.Add(1)

		killed, err := cfg.Tear(ctx)
		if err != nil {
			return rep, fmt.Errorf("the tear: %w", err)
		}

		if !killed {
			return rep, errors.New("the tear: the hook was not killed inside its write")
		}

		kills.Add(1)
		rep.Tears = 1

		// Recover the tear now, with no kill pending: a timed kill that lands in a later hook after
		// recovery truncated the torn line and before its log.torn_tail record is written would
		// otherwise remove the only torn tail of the run.
		if err := cfg.AfterTear(ctx); err != nil {
			return rep, fmt.Errorf("the hook after the tear: %w", err)
		}

		rep.Acked = append(rep.Acked, afterTearCall)
	}

	for range cfg.Workers {
		wg.Go(func() {
			for ctx.Err() == nil && kills.Load() < int64(cfg.Kills) {
				n := next.Add(1) - 1
				if n >= limit {
					return
				}

				attempts.Add(1)

				end, err := cfg.Spawn(ctx, int(n), cfg.delay(int(n)))

				mu.Lock()
				if err != nil && firstErr == nil {
					firstErr = fmt.Errorf("attempt %d: %w", n, err)
					cancel()
				}
				if err == nil && end.Acked {
					rep.Acked = append(rep.Acked, int(n))
				}
				mu.Unlock()

				if err != nil {
					return
				}

				if end.Killed {
					kills.Add(1)
				}
			}
		})
	}

	wg.Wait()

	rep.Kills, rep.Attempts = int(kills.Load()), int(attempts.Load())

	if firstErr != nil {
		return rep, firstErr
	}

	if rep.Kills < cfg.Kills {
		return rep, fmt.Errorf("only %d kills in %d attempts: raise --max-delay", rep.Kills, rep.Attempts)
	}

	if err := cfg.Final(ctx); err != nil {
		return rep, fmt.Errorf("the hook after the last kill: %w", err)
	}

	rep.Acked = append(rep.Acked, finalCall)

	if cfg.Flush != nil { // a finished hook may have left its record to the next one
		if _, err := cfg.Flush(ctx); err != nil {
			return rep, err
		}
	}

	var err error
	if rep.Verify, rep.VerifyExit, err = cfg.Verify(ctx); err != nil {
		return rep, err
	}

	rep.logScan, err = scanLog(cfg.Home) // a line that is not a record fails closed

	return rep, err
}

// timedRecords counts the records of the timed hooks (calls 0, 1, 2, …), without those of the
// calibration, the tear, the hook after it and the final hook, which every run writes.
func (r killReport) timedRecords() int {
	records := 0
	for n := range r.Attempts {
		records += r.Calls[toolUseID(n)]
	}

	return records
}

// recordViolations: every hook that reported its append still has its record after all recoveries, and
// no hook has two. A killed hook may have none or one, so the run has no exact record count.
func recordViolations(rep killReport) []string {
	var v []string

	lost := slices.DeleteFunc(slices.Clone(rep.Acked), func(n int) bool { return rep.Calls[toolUseID(n)] > 0 })
	if len(lost) > 0 {
		v = append(v, fmt.Sprintf("%d finished hooks without their record (first: call %d)", len(lost), slices.Min(lost)))
	}

	repeated := 0
	for id, c := range rep.Calls {
		if id != "" && c > 1 { // "" are the log's own records
			repeated++
		}
	}

	if repeated > 0 {
		v = append(v, fmt.Sprintf("%d hooks with more than one record", repeated))
	}

	return v
}

// killViolations returns the failed assertions of the kill test; none means pass.
func killViolations(rep killReport, want int) []string {
	var v []string
	if rep.Kills < want {
		v = append(v, fmt.Sprintf("%d kills, want at least %d", rep.Kills, want))
	}

	if rep.timedRecords() == 0 && rep.TornTails <= rep.Tears {
		v = append(v, fmt.Sprintf("%d records, no record or torn line of a timed hook: no hook wrote while others were killed", rep.Records))
	}

	v = append(v, recordViolations(rep)...)

	if rep.DuplicateSeq > 0 {
		v = append(v, fmt.Sprintf("%d duplicate seq", rep.DuplicateSeq))
	}
	if rep.TornTails < 1 {
		v = append(v, "no torn tail recovered: kills did not exercise crash recovery")
	}

	return append(v, verifyViolation(rep.Verify, rep.VerifyExit)...)
}

// tearEnv returns the hook environment for a split-write pause; zero asks for nothing.
func tearEnv(d time.Duration) []string {
	if d <= 0 {
		return nil
	}

	return []string{"SECRUNA_TEST_TEAR_PAUSE=" + d.String()}
}

// killHook runs hook n of bin against home and sends it SIGKILL after the delay.
func killHook(bin, home string, env ...string) func(context.Context, int, time.Duration) (hookEnd, error) {
	return func(ctx context.Context, n int, after time.Duration) (hookEnd, error) {
		cmd := hookCmd(ctx, bin, home, eventOf(n), hookPayload(eventOf(n), n), env...)

		var stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = io.Discard, &stderr
		cmd.WaitDelay = time.Second // a child that keeps the pipe open does not block Wait

		if err := cmd.Start(); err != nil {
			return hookEnd{}, errors.New("the hook did not start")
		}

		timer := time.AfterFunc(after, func() { _ = cmd.Process.Kill() }) // SIGKILL on Unix
		err := cmd.Wait()
		timer.Stop()

		var exitErr *exec.ExitError
		if err != nil && !errors.As(err, &exitErr) {
			return hookEnd{}, errors.New("the hook could not be waited for")
		}

		if !cmd.ProcessState.Exited() {
			return hookEnd{Killed: true}, nil
		}

		holds, err := concurrencySample(sample{Exit: cmd.ProcessState.ExitCode(), Stderr: stderr.Bytes()})

		var failure *hookFailure
		if err != nil && !errors.As(err, &failure) && !errors.Is(err, errNoHoldLine) {
			return hookEnd{}, err
		}

		return hookEnd{Acked: err == nil && len(holds) > 0}, nil
	}
}

// tornTailSeen reports whether the newest daily file of home ends inside a line: a hook is in the
// pause of its split write. No file, an empty file or a read error is not a torn tail.
func tornTailSeen(home string) bool {
	dir := filepath.Join(home, "events")

	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}

	newest := ""
	for _, e := range entries { // ReadDir sorts by name: date order
		if e.Type().IsRegular() && dayFileName.MatchString(e.Name()) {
			newest = e.Name()
		}
	}

	if newest == "" {
		return false
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return false
	}
	defer func() { _ = root.Close() }()

	f, err := root.Open(newest)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return false
	}

	last := make([]byte, 1)
	if _, err := f.ReadAt(last, info.Size()-1); err != nil {
		return false
	}

	return last[0] != '\n'
}

// tearHook runs one hook of bin against home, polls the log every millisecond and kills the hook
// as soon as its split write has left half a line. A hook that ends first, or that is still running
// after tearWait, is not a tear: killed is false and the run fails.
func tearHook(bin, home string, env ...string) func(context.Context) (bool, error) {
	return func(ctx context.Context) (bool, error) {
		cmd := hookCmd(ctx, bin, home, "PreToolUse", hookPayload("PreToolUse", tearCall), env...)
		cmd.Stdout, cmd.Stderr = io.Discard, io.Discard

		if err := cmd.Start(); err != nil {
			return false, errors.New("the hook did not start")
		}

		var waitErr error
		done := make(chan struct{})
		go func() { waitErr = cmd.Wait(); close(done) }()

		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()

		deadline := time.NewTimer(tearWait)
		defer deadline.Stop()

		for {
			select {
			case <-done:
				var exitErr *exec.ExitError
				if waitErr != nil && !errors.As(waitErr, &exitErr) {
					return false, errors.New("the hook could not be waited for")
				}

				return false, nil // it ended before a torn tail was seen
			case <-deadline.C:
				_ = cmd.Process.Kill()
				<-done

				return false, nil
			case <-tick.C:
				if tornTailSeen(home) {
					_ = cmd.Process.Kill() // SIGKILL on Unix
					<-done

					return cmd.ProcessState != nil && !cmd.ProcessState.Exited(), nil
				}
			}
		}
	}
}

func eventOf(n int) string {
	if n%4 == 3 {
		return "PostToolUse"
	}

	return "PreToolUse"
}

// killCmd is `benchhook kill --kills 200 [--workers 8] [--max-delay 30ms] [--tear-pause 50ms] [--binary FILE]`.
func killCmd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("kill", flag.ContinueOnError)
	fs.SetOutput(stderr)
	kills := fs.Int("kills", 200, "hooks to end with SIGKILL")
	workers := fs.Int("workers", 8, "parallel goroutines")
	maxDelay := fs.Duration("max-delay", 0, "each hook is killed after a delay below this (0: 1.5 × the slowest of unkilled hooks 2-5; hook 1 warms the policy cache)")
	tearPause := fs.Duration("tear-pause", defaultTearPause, "split-write pause in benchlock hooks (0 to 1s)")
	seed := fs.Uint64("seed", 1, "seed of the kill delays")
	binary := fs.String("binary", "", "a secruna built with -tags "+hookBuildTags+" (default: build one)")

	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *kills < 1 || *kills > maxKills ||
		*workers < 1 || *workers > maxWorkers || *maxDelay < 0 || *maxDelay > 10*time.Second ||
		*tearPause < 0 || *tearPause > maxTearPause {
		return fail(stderr, exitUsage, "kill: --kills 1-%d, --workers 1-%d, --max-delay 0 (calibrate) to 10s, --tear-pause 0 to %v", maxKills, maxWorkers, maxTearPause)
	}

	bin, home, tmp, err := benchEnv(ctx, *binary, stderr)
	defer func() { _ = os.RemoveAll(tmp) }()

	if err != nil {
		return fail(stderr, exitFail, "kill: %v", err)
	}

	env := tearEnv(*tearPause)

	if *maxDelay == 0 { // spread the kills over a whole hook's life, so that some land in its write
		for n := range calibrationHooks {
			s, err := timeProcess(ctx, hookCmd(ctx, bin, home, "PreToolUse", hookPayload("PreToolUse", calibrationCall-n), env...))
			if err != nil {
				return fail(stderr, exitFail, "kill: calibration: %v", err)
			}

			if n > 0 { // the first call compiles the policy cache
				*maxDelay = max(*maxDelay, time.Duration(s.MS*1.5*float64(time.Millisecond)))
			}
		}
	}

	// whole runs hook n to its end; it must report its append, which also ran the recovery of §8.6.
	whole := func(n int) func(context.Context) error {
		return func(ctx context.Context) error {
			s, err := timeProcess(ctx, hookCmd(ctx, bin, home, "PreToolUse", hookPayload("PreToolUse", n)))
			if err != nil {
				return err
			}

			holds, err := concurrencySample(s)
			if err == nil && len(holds) == 0 {
				err = errors.New("the hook appended nothing")
			}

			return err
		}
	}

	cfg := killConfig{
		Kills: *kills, Workers: *workers, MaxDelay: *maxDelay, Seed: *seed, Home: home,
		Spawn: killHook(bin, home, env...), AfterTear: whole(afterTearCall), Final: whole(finalCall),
		Flush: flushLog(home, time.Now()), Verify: verifyLog(bin, home),
	}

	if *tearPause > 0 { // a pause leaves half a line to see: one kill inside a write, not left to timing
		cfg.Tear = tearHook(bin, home, env...)
	}

	rep, err := runKill(ctx, cfg)
	if err != nil {
		return fail(stderr, exitFail, "kill: %v", err)
	}

	if _, err := fmt.Fprintf(stdout, "kills %d of %d attempts (want at least %d), delays below %v\nrecords %d (%d of timed hooks) · finished hooks that reported their record %d · torn tails recovered %d · duplicate seq %d\nverify %s (exit %d)\n",
		rep.Kills, rep.Attempts, *kills, *maxDelay, rep.Records, rep.timedRecords(), len(rep.Acked), rep.TornTails, rep.DuplicateSeq, rep.Verify, rep.VerifyExit); err != nil {
		return exitInternal
	}

	return verdict(stdout, stderr, killViolations(rep, *kills))
}
