// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/guard/hook"
)

// Limits and gates of the concurrency benchmark (guard-runtime §20.3, NFR-3.5).
const (
	maxWorkers      = 256
	maxCallsPerWork = 100000
	holdP99LimitMS  = 20.0
	holdP999LimitMS = 100.0
	maxHold         = 10 * time.Second // a hold time above it is not a measurement
	maxHoldsPerLine = 64
	maxLogLine      = 64 << 10 // a stored record is at most 16 KiB (§8.6 step 1)
	holdLinePrefix  = `{"lock_hold_ns":`
	holdAfterPrefix = `{"lock_hold_after_ns":`
	hookBuildTags   = "benchlock,testkeys" // benchlock: hold times; testkeys: SECRUNA_TEST_NOW (SEC-7)
	buildTimeout    = 10 * time.Minute     // a build with an empty cache on a busy runner
	verifyTimeout   = time.Minute
	maxStderrTail   = 512 // bytes of stderr kept of a hook that did not say why it failed
	maxEndGroups    = 20  // lines of the summary of such hooks
)

var dayFileName = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}\.jsonl$`)

// hookCall is one hook process of the run: its number, its native event, its clock and its stdin.
type hookCall struct {
	N       int
	Event   string // PreToolUse (a decision record) or PostToolUse (an outcome record)
	Now     time.Time
	Payload []byte
}

// concurrencyConfig is everything runConcurrency needs; the processes and the verifier are injected.
type concurrencyConfig struct {
	Workers, Calls int
	Midnight       time.Time     // the simulated UTC midnight the run crosses
	Step           time.Duration // simulated time between two consecutive calls
	Home           string
	Spawn          func(ctx context.Context, c hookCall) ([]time.Duration, error) // the hold times of one hook
	Flush          func(ctx context.Context) ([]time.Duration, error)             // appends the records that still wait for the lock; nil: none can
	Verify         func(ctx context.Context) (line string, code int, err error)   // guard log --verify
}

// call returns call n of the run: half the calls before Midnight, half after; every fourth an outcome.
func (c concurrencyConfig) call(n int) hookCall {
	event := "PreToolUse"
	if n%4 == 3 {
		event = "PostToolUse"
	}

	return hookCall{N: n, Event: event, Now: c.Midnight.Add(time.Duration(n-c.Workers*c.Calls/2) * c.Step), Payload: hookPayload(event, n)}
}

// hookPayload is a Claude Code payload of event with the unique tool_use_id of call n.
func hookPayload(event string, n int) []byte {
	p := map[string]any{
		"session_id": "4f1c2a90-7b3e-4d1a-9c55-2e8f0a6b0001", "transcript_path": "/home/alice/.claude/transcript-01.jsonl",
		"cwd": "/home/alice/src/acme-app", "permission_mode": "default", "hook_event_name": event, "tool_name": "Bash",
		"tool_input": map[string]any{"command": "npm test"}, "tool_use_id": toolUseID(n),
	}
	if event == "PostToolUse" {
		p["tool_response"], p["duration_ms"] = map[string]string{"stdout": "ok"}, 41
	}

	raw, err := json.Marshal(p)
	if err != nil {
		return []byte(`{}`)
	}

	return corpusForOS(runtime.GOOS, raw) // the home a user of the host has, as in the latency corpus
}

// toolUseID is the tool_use_id of call n; its records carry it.
func toolUseID(n int) string { return fmt.Sprintf("toolu_bench_%07d", n) }

// logFile is one daily file of the log: its record count and its first and last seq.
type logFile struct {
	Name        string `json:"name"`
	Records     int    `json:"records"`
	First, Last int64
}

// logScan is what scanLog reads from the daily files.
type logScan struct {
	Files        []logFile      `json:"files"`
	Records      int            `json:"records"`
	DuplicateSeq int            `json:"duplicate_seq"`
	TornTails    int            `json:"torn_tails"` // guard.error log.torn_tail records: recoveries of §8.6 step 5
	SeqGaps      int            `json:"seq_gaps"`   // records whose seq is not the previous record's + 1
	FirstGap     int64          `json:"first_gap"`  // the seq before the first gap
	Calls        map[string]int `json:"-"`          // records per tool_use_id ("" for a record of none)
	lastSeq      *int64
}

// concurrencyReport is the outcome of one run.
type concurrencyReport struct {
	Workers, Calls int
	HoldP999       float64 // 99.9th percentile of the lock hold times in milliseconds (NFR-3.5)
	logScan
	Verify     string
	VerifyExit int
	Hold       stats                // lock hold times in milliseconds, from the benchlock instrumentation
	Unmeasured int                  // hooks that wrote no hold line
	Failures   map[int]string       // failure kind per call; never payload or error text
	Ends       map[int]hookEndState // how the process ended, for the calls whose hook named no failure kind
}

// errNoHoldLine: a hook's stderr has no hold line; the run counts it and goes on.
var errNoHoldLine = errors.New("no lock hold line: build the hook with -tags " + hookBuildTags)

// runConcurrency spawns Workers goroutines that each run Calls hooks against one home, the calls
// numbered in start order so that the simulated clock crosses Midnight; then it reads the log and
// verifies it. A hook without a hold line is counted; any other spawn error stops the run.
func runConcurrency(ctx context.Context, cfg concurrencyConfig) (concurrencyReport, error) {
	rep := concurrencyReport{Workers: cfg.Workers, Calls: cfg.Calls, Failures: map[int]string{}, Ends: map[int]hookEndState{}}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		mu       sync.Mutex
		holds    []float64
		firstErr error
		next     atomic.Int64
		wg       sync.WaitGroup
	)

	for range cfg.Workers {
		wg.Go(func() {
			for range cfg.Calls {
				if ctx.Err() != nil {
					return
				}

				n := int(next.Add(1) - 1)
				h, err := cfg.Spawn(ctx, cfg.call(n))

				mu.Lock()
				var failure *hookFailure
				if errors.As(err, &failure) {
					rep.Failures[n] = failure.reason
					if failure.end != nil {
						rep.Ends[n] = *failure.end
					}
					err = failure.cause
				}
				switch {
				case errors.Is(err, errNoHoldLine): // the hook ended before its line (watchdog, crash)
					rep.Unmeasured++
				case err != nil && firstErr == nil:
					firstErr = fmt.Errorf("call %d: %w", n, err)
					cancel()
				}
				for _, d := range h {
					holds = append(holds, float64(d)/float64(time.Millisecond))
				}
				mu.Unlock()
			}
		})
	}

	wg.Wait()

	if firstErr != nil {
		return rep, firstErr
	}

	if err := ctx.Err(); err != nil {
		return rep, err
	}

	if cfg.Flush != nil {
		h, err := cfg.Flush(ctx)
		if err != nil {
			return rep, err
		}

		for _, d := range h {
			holds = append(holds, float64(d)/float64(time.Millisecond))
		}
	}

	scan, err := scanLog(cfg.Home)
	if err != nil {
		return rep, err
	}

	rep.logScan, rep.Hold = scan, summarize(holds)
	rep.HoldP999 = holdPercentile(holds, 99.9)

	rep.Verify, rep.VerifyExit, err = cfg.Verify(ctx)

	return rep, err
}

// concurrencyViolations returns the failed assertions of §20.3; none means pass.
func concurrencyViolations(rep concurrencyReport) []string {
	want := rep.Workers * rep.Calls

	var v []string
	if len(rep.Failures) > 0 {
		v = append(v, fmt.Sprintf("%d hooks reported a failure", len(rep.Failures)))
	}
	if rep.Records != want {
		v = append(v, fmt.Sprintf("%d records, want %d", rep.Records, want))
	}

	v = append(v, callViolations(rep.logScan, want)...)

	if rep.DuplicateSeq > 0 {
		v = append(v, fmt.Sprintf("%d duplicate seq", rep.DuplicateSeq))
	}

	if rep.SeqGaps > 0 {
		v = append(v, fmt.Sprintf("seq not consecutive at %d record(s): first seq gap after seq %d", rep.SeqGaps, rep.FirstGap))
	}

	if len(rep.Files) < 2 {
		v = append(v, fmt.Sprintf("%d daily file(s): the run did not span the simulated midnight", len(rep.Files)))
	}

	for i := 1; i < len(rep.Files); i++ {
		if a, b := rep.Files[i-1], rep.Files[i]; b.First != a.Last+1 {
			v = append(v, fmt.Sprintf("seq not continuous from %s (last %d) to %s (first %d)", a.Name, a.Last, b.Name, b.First))
		}
	}

	v = append(v, verifyViolation(rep.Verify, rep.VerifyExit)...)

	if rep.Unmeasured > 0 {
		v = append(v, fmt.Sprintf("%d hooks wrote no lock hold line (deadline, crash or not a benchlock build)", rep.Unmeasured))
	}

	if rep.Hold.N != rep.Records {
		v = append(v, fmt.Sprintf("hold times of %d appends, want one per record (%d); the hook must be built with -tags %s", rep.Hold.N, rep.Records, hookBuildTags))
	}

	if rep.Hold.N > 0 && rep.Hold.P99 > holdP99LimitMS {
		v = append(v, fmt.Sprintf("lock hold p99 %.3f ms is above %g ms", rep.Hold.P99, holdP99LimitMS))
	}

	// The maximum is reported and not gated (ADR 0038): over 16,000 holds it is one descheduling
	// of the lock holder by the kernel. The record counts and the chain above stay hard gates.
	if rep.Hold.N > 0 && rep.HoldP999 > holdP999LimitMS {
		v = append(v, fmt.Sprintf("lock hold p99.9 %.3f ms is above %g ms", rep.HoldP999, holdP999LimitMS))
	}

	return v
}

// callViolations: each of the want calls has exactly one record, and no record belongs to no call,
// so that a lost record cannot hide behind an extra one while the totals still match.
func callViolations(scan logScan, want int) []string {
	var v []string

	missing, repeated, firstMissing, firstRepeated, ofCalls := 0, 0, -1, -1, 0
	for n := range want {
		c := scan.Calls[toolUseID(n)]
		ofCalls += c

		switch {
		case c == 0:
			if missing++; firstMissing < 0 {
				firstMissing = n
			}
		case c > 1:
			if repeated++; firstRepeated < 0 {
				firstRepeated = n
			}
		}
	}

	if missing > 0 {
		v = append(v, fmt.Sprintf("%d calls without a record (first: call %d)", missing, firstMissing))
	}

	if repeated > 0 {
		v = append(v, fmt.Sprintf("%d calls with more than one record (first: call %d)", repeated, firstRepeated))
	}

	if other := scan.Records - ofCalls; other > 0 {
		v = append(v, fmt.Sprintf("%d records of no benchmark call", other))
	}

	return v
}

func verifyViolation(line string, code int) []string {
	if code != 0 || !strings.HasPrefix(line, "chain intact") {
		return []string{fmt.Sprintf("guard log --verify: %q (exit %d)", line, code)}
	}

	return nil
}

// scanLog reads every daily file of home in date order. A line that is not a record with a seq is
// an error: the run is not assessed.
func scanLog(home string) (logScan, error) {
	scan := logScan{Calls: map[string]int{}}

	entries, err := os.ReadDir(filepath.Join(home, "events"))
	if err != nil {
		return scan, errors.New("cannot read the events directory of the home")
	}

	seen := map[int64]bool{}

	for _, e := range entries { // ReadDir sorts by name: date order
		if !e.Type().IsRegular() || !dayFileName.MatchString(e.Name()) {
			continue
		}

		f, err := scanFile(filepath.Join(home, "events", e.Name()), seen, &scan)
		if err != nil {
			return scan, err
		}

		scan.Files = append(scan.Files, f)
	}

	return scan, nil
}

func scanFile(path string, seen map[int64]bool, scan *logScan) (logFile, error) {
	lf := logFile{Name: filepath.Base(path)}

	fh, err := os.Open(path) //nolint:gosec // G304: a daily file of the benchmark's own home
	if err != nil {
		return lf, fmt.Errorf("cannot read %s", lf.Name)
	}
	defer func() { _ = fh.Close() }()

	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 0, 4096), maxLogLine)

	for sc.Scan() {
		var rec struct {
			Seq       *int64 `json:"seq"`
			ToolUseID string `json:"tool_use_id"`
		}
		if json.Unmarshal(sc.Bytes(), &rec) != nil || rec.Seq == nil {
			return lf, fmt.Errorf("%s line %d is not a record", lf.Name, lf.Records+1)
		}

		if seen[*rec.Seq] {
			scan.DuplicateSeq++
		}

		if prev := scan.lastSeq; prev != nil && *rec.Seq != *prev+1 {
			if scan.SeqGaps++; scan.SeqGaps == 1 {
				scan.FirstGap = *prev
			}
		}

		seen[*rec.Seq], scan.lastSeq = true, rec.Seq
		scan.Calls[rec.ToolUseID]++

		if lf.Records == 0 {
			lf.First = *rec.Seq
		}

		lf.Last = *rec.Seq
		lf.Records++
		scan.Records++

		if bytes.Contains(sc.Bytes(), []byte(`"log.torn_tail"`)) {
			scan.TornTails++
		}
	}

	if sc.Err() != nil {
		return lf, fmt.Errorf("%s has an unreadable or overlong line", lf.Name)
	}

	return lf, nil
}

// parseHolds reads the one hold-time line {"lock_hold_ns":[…]} that a benchlock hook writes to stderr
// and the at most one {"lock_hold_after_ns":[…]} of its appends after the answer (maintenance).
func parseHolds(stderr []byte) ([]time.Duration, error) {
	var line, after []byte

	for l := range bytes.Lines(stderr) {
		for _, h := range []struct {
			prefix string
			dst    *[]byte
		}{{holdLinePrefix, &line}, {holdAfterPrefix, &after}} {
			if bytes.HasPrefix(l, []byte(h.prefix)) {
				if *h.dst != nil {
					return nil, errors.New("more than one lock hold line of a kind")
				}

				*h.dst = l
			}
		}
	}

	if line == nil {
		return nil, errNoHoldLine
	}

	var v struct {
		NS    []int64 `json:"lock_hold_ns"`
		After []int64 `json:"lock_hold_after_ns"`
	}
	if err := json.Unmarshal(line, &v); err != nil || v.After != nil || len(v.NS) > maxHoldsPerLine {
		return nil, errors.New("the lock hold line is malformed")
	}

	if after != nil {
		var a struct {
			NS []int64 `json:"lock_hold_after_ns"`
		}
		if err := json.Unmarshal(after, &a); err != nil || len(a.NS) == 0 || len(a.NS) > maxHoldsPerLine {
			return nil, errors.New("the lock hold line after the answer is malformed")
		}

		v.NS = append(v.NS, a.NS...)
	}

	out := make([]time.Duration, 0, len(v.NS))
	for _, ns := range v.NS {
		if d := time.Duration(ns); d <= 0 || d > maxHold {
			return nil, errors.New("a lock hold time is out of range")
		}

		out = append(out, time.Duration(ns))
	}

	return out, nil
}

// repoRoot returns the closest directory at or above dir that holds the go wrapper and the secruna command.
func repoRoot(dir string) (string, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", errors.New("cannot resolve the working directory")
	}

	for {
		_, gerr := os.Stat(filepath.Join(dir, "tools", "go"))
		_, cerr := os.Stat(filepath.Join(dir, "cmd", "secruna", "main.go"))
		if gerr == nil && cerr == nil {
			return dir, nil
		}

		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("cannot build the hook outside the secruna repository: give --binary")
		}

		dir = parent
	}
}

// buildHook builds secruna with the bench tags into dir, from the repository around the working directory.
func buildHook(ctx context.Context, dir string, timeout time.Duration, stderr io.Writer) (string, error) {
	root, err := repoRoot(".")
	if err != nil {
		return "", err
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	bin := filepath.Join(dir, "secruna")
	cmd := exec.CommandContext(ctx, filepath.Join(root, "tools", "go"), "build", "-tags", hookBuildTags, "-o", bin, "./cmd/secruna") //nolint:gosec // G204: the repository's go wrapper, fixed arguments, a temporary output path
	cmd.Dir, cmd.Stdout, cmd.Stderr = root, stderr, stderr
	cmd.WaitDelay = time.Second // a compiler that outlives the go command does not block Wait

	if err := cmd.Run(); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return "", fmt.Errorf("./cmd/secruna did not build within %s", timeout)
		}

		return "", errors.New("cannot build ./cmd/secruna with -tags " + hookBuildTags)
	}

	return bin, nil
}

// hookCmd is one "guard hook" process of bin against home.
func hookCmd(ctx context.Context, bin, home, event string, payload []byte, env ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, bin, "guard", "hook", "--client", "claude-code", "--event", event, "--home", home) //nolint:gosec // G204: the binary under test
	cmd.Env = append(append(os.Environ(), "SECRUNA_HOME="+home), env...)
	cmd.Stdin = bytes.NewReader(payload)

	return cmd
}

// verifyLog runs "secruna guard log --verify" of bin against home (§8.8) and returns its line and its
// exit code: 0 intact, 1 broken. Any other end is an error: the log is not verified.
func verifyLog(bin, home string) func(context.Context) (string, int, error) {
	return func(ctx context.Context) (string, int, error) {
		ctx, cancel := context.WithTimeout(ctx, verifyTimeout)
		defer cancel()

		cmd := exec.CommandContext(ctx, bin, "guard", "log", "--verify")
		cmd.Env = append(os.Environ(), "SECRUNA_HOME="+home)
		cmd.WaitDelay = time.Second

		out, err := cmd.Output()

		var exitErr *exec.ExitError
		if err != nil && (!errors.As(err, &exitErr) || exitErr.ExitCode() != 1) {
			return "", 0, errors.New("guard log --verify gave no verdict; the event log is not verified")
		}

		return strings.TrimSpace(string(out)), cmd.ProcessState.ExitCode(), nil
	}
}

// flushLog appends the records of home that still wait for the lock after the last hook, as the next
// hook would, and returns the hold times of these appends. now dates the log's own records.
func flushLog(home string, now time.Time) func(context.Context) ([]time.Duration, error) {
	return func(ctx context.Context) ([]time.Duration, error) {
		log, err := eventlog.Open(eventlog.Config{
			Home: home, ChainID: eventlog.HomeChainID(home), OS: runtime.GOOS, Version: "0.0.0-benchhook",
			Now: func() time.Time { return now }, NewID: eventlog.NewEventID,
		})
		if err != nil {
			return nil, errors.New("cannot open the event log")
		}

		if err := log.Flush(ctx); err != nil {
			return nil, errors.New("the waiting records could not be appended")
		}

		return log.Holds(), nil
	}
}

// benchEnv is the binary and the home of a run: --binary, or secruna built with the bench tags.
func benchEnv(ctx context.Context, binary string, stderr io.Writer) (bin, home, tmp string, err error) {
	if tmp, err = os.MkdirTemp("", "benchhook-"); err != nil {
		return "", "", "", errors.New("cannot create a temporary directory")
	}

	if bin = binary; bin == "" {
		bin, err = buildHook(ctx, tmp, buildTimeout, stderr)
	} else {
		bin, err = filepath.Abs(binary)
	}

	if err != nil {
		return "", "", tmp, err
	}

	pol, err := genPolicy(200, 20, 50)
	if err != nil {
		return "", "", tmp, err
	}

	home, err = newHome(tmp, 1, pol)

	return bin, home, tmp, err
}

// concurrencyCmd is `benchhook concurrency --workers 16 --calls 1000 [--binary FILE] [--midnight T]`.
func concurrencyCmd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("concurrency", flag.ContinueOnError)
	fs.SetOutput(stderr)
	workers := fs.Int("workers", 16, "parallel goroutines, each spawning hooks one after another")
	calls := fs.Int("calls", 1000, "hooks per worker")
	binary := fs.String("binary", "", "a secruna built with -tags "+hookBuildTags+" (default: build one)")
	midnight := fs.String("midnight", "", "the simulated UTC midnight, RFC 3339 (default: the next one)")
	step := fs.Duration("step", 10*time.Millisecond, "simulated time between two calls")

	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *workers < 1 || *workers > maxWorkers ||
		*calls < 1 || *calls > maxCallsPerWork || *step <= 0 || *step > time.Minute {
		return fail(stderr, exitUsage, "concurrency: --workers 1-%d, --calls 1-%d, --step up to 1m", maxWorkers, maxCallsPerWork)
	}

	mid := time.Now().UTC().Truncate(24 * time.Hour).Add(24 * time.Hour)
	if *midnight != "" {
		t, err := time.Parse(time.RFC3339, *midnight)
		if err != nil || !t.Equal(t.Truncate(24*time.Hour)) {
			return fail(stderr, exitUsage, "concurrency: --midnight must be a UTC midnight in RFC 3339")
		}

		mid = t.UTC()
	}

	bin, home, tmp, err := benchEnv(ctx, *binary, stderr)
	defer func() { _ = os.RemoveAll(tmp) }()

	if err != nil {
		return fail(stderr, exitFail, "concurrency: %v", err)
	}

	cfg := concurrencyConfig{
		Workers: *workers, Calls: *calls, Midnight: mid, Step: *step, Home: home, Verify: verifyLog(bin, home),
		Flush: flushLog(home, mid),
		Spawn: func(ctx context.Context, c hookCall) ([]time.Duration, error) {
			return spawnHook(ctx, spawnTimeout, func(ctx context.Context) *exec.Cmd {
				return hookCmd(ctx, bin, home, c.Event, c.Payload, "SECRUNA_TEST_NOW="+c.Now.Format(time.RFC3339Nano))
			})
		},
	}

	rep, err := runConcurrency(ctx, cfg)
	if err != nil {
		return fail(stderr, exitFail, "concurrency: %v", err)
	}

	files := make([]string, 0, len(rep.Files))
	for _, f := range rep.Files {
		files = append(files, fmt.Sprintf("%s seq %d-%d (%d records)", f.Name, f.First, f.Last, f.Records))
	}

	_, err = fmt.Fprintf(stdout, "workers %d × calls %d across the simulated midnight %s\nrecords %d (want %d)\n"+
		"duplicate seq %d\ndaily files %s\nverify %s (exit %d)\nlock hold n %d · p50 %.3f ms · p99 %.3f ms · p99.9 %.3f ms · max %.3f ms (limits p99 %g ms, p99.9 %g ms; maximum reported, not gated)\n"+
		"hooks without a hold line %d\n",
		rep.Workers, rep.Calls, mid.Format(time.RFC3339), rep.Records, rep.Workers*rep.Calls, rep.DuplicateSeq,
		strings.Join(files, " · "), rep.Verify, rep.VerifyExit, rep.Hold.N, rep.Hold.P50, rep.Hold.P99, rep.HoldP999, rep.Hold.Max, holdP99LimitMS, holdP999LimitMS,
		rep.Unmeasured)
	if err != nil {
		return exitInternal
	}

	for _, line := range append([]string{failureSummary(rep)}, endSummary(rep)...) {
		if _, err := fmt.Fprintln(stdout, line); err != nil {
			return exitInternal
		}
	}
	return verdict(stdout, stderr, concurrencyViolations(rep))
}

// verdict prints each violation as a FAIL line to stderr, or "pass" to stdout.
func verdict(stdout, stderr io.Writer, violations []string) int {
	for _, line := range violations {
		if _, err := fmt.Fprintln(stderr, "FAIL", line); err != nil {
			return exitInternal
		}
	}

	if len(violations) > 0 {
		return exitFail
	}

	if _, err := fmt.Fprintln(stdout, "pass"); err != nil {
		return exitInternal
	}

	return exitOK
}

// hookFailure preserves missing timing telemetry while allowing the remaining calls to run.
type hookFailure struct {
	reason string
	cause  error
	end    *hookEndState // set when the hook named no failure kind
}

// hookEndState is how a hook process ended that did not say why.
type hookEndState struct {
	Exit    int    // -1: no exit code
	Signal  string // "" for none
	Elapsed time.Duration
	Stderr  string // stderrTail
}

func (f *hookFailure) Error() string { return "hook failure: " + f.reason }
func (f *hookFailure) Unwrap() error { return f.cause }

// spawnHook runs one hook, which build makes for a context ending after timeout, and returns its lock hold
// times. A hook that names a failure kind, does not start, is killed or exits non-zero without a reason
// is a *hookFailure, so that the run goes on; only the end of ctx and telemetry that is malformed stop it.
func spawnHook(ctx context.Context, timeout time.Duration, build func(context.Context) *exec.Cmd) ([]time.Duration, error) {
	r := runMeasured(ctx, timeout, build)
	if ctx.Err() != nil {
		return nil, errors.New("the run ended before the hook")
	}

	end := hookEndState{Exit: -1, Elapsed: sampleTime(r.sample), Stderr: stderrTail(r.sample.Stderr)}

	if r.startErr != nil {
		var errno syscall.Errno
		if end.Stderr = "the process did not start"; errors.As(r.startErr, &errno) {
			end.Stderr = errno.Error() // the text without the path
		}

		return nil, &hookFailure{reason: "start_failure", cause: errNoHoldLine, end: &end}
	}

	end.Exit, end.Signal = r.sample.Exit, signalOf(r.state)

	reason := ""
	switch {
	case r.timedOut:
		reason, end.Elapsed = "benchhook_timeout", max(end.Elapsed, timeout)
	case end.Signal != "":
		reason = "signal"
	case !r.exited():
		return nil, errors.New("the process did not exit normally")
	default:
		return concurrencySample(r.sample)
	}

	h, err := parseHolds(r.sample.Stderr)
	if err != nil {
		h, err = nil, errNoHoldLine
	}

	return h, &hookFailure{reason: reason, cause: err, end: &end}
}

func sampleTime(s sample) time.Duration { return time.Duration(s.MS * float64(time.Millisecond)) }

// signalOf returns the name of the signal that ended the process, or "".
func signalOf(state *os.ProcessState) string {
	if ws, ok := state.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return ws.Signal().String()
	}

	return ""
}

// stderrTail returns the end of a hook's stderr without the lines of the instrumentation. The payloads of the
// benchmark are its own, so the text holds nothing of a user.
func stderrTail(stderr []byte) string {
	var b []byte

	for l := range bytes.Lines(stderr) {
		instrumented := slices.ContainsFunc([]string{holdLinePrefix, holdAfterPrefix, `{"hook_failure":`, `{"cause":`}, func(prefix string) bool {
			return bytes.HasPrefix(l, []byte(prefix))
		})
		if !instrumented {
			b = append(b, l...)
		}
	}

	return string(b[max(len(b)-maxStderrTail, 0):])
}

// endSummary groups the hooks that named no failure kind by how they ended: a crash, a kill, a process that
// did not start and the timeout of this program differ in exit code, signal, time and text.
func endSummary(rep concurrencyReport) []string {
	type key struct {
		reason string
		exit   int
		signal string
		late   int // 1: at or after the hook's own deadline
		stderr string
	}

	type group struct {
		calls    []int
		min, max time.Duration
	}

	groups := map[key]group{}

	for n, end := range rep.Ends {
		k := key{reason: rep.Failures[n], exit: end.Exit, signal: cmp.Or(end.Signal, "none"), stderr: end.Stderr}
		if end.Elapsed >= hook.LocalDeadline {
			k.late = 1
		}

		g, ok := groups[k]
		if !ok {
			g.min = end.Elapsed
		}

		groups[k] = group{calls: append(g.calls, n), min: min(g.min, end.Elapsed), max: max(g.max, end.Elapsed)}
	}

	keys := slices.SortedFunc(maps.Keys(groups), func(a, b key) int {
		return cmp.Or(cmp.Compare(a.reason, b.reason), cmp.Compare(a.exit, b.exit), cmp.Compare(a.signal, b.signal),
			cmp.Compare(a.late, b.late), cmp.Compare(a.stderr, b.stderr))
	})

	lines := make([]string, 0, len(keys))

	for i, k := range keys {
		if i == maxEndGroups {
			lines = append(lines, fmt.Sprintf("%d more kinds of end", len(keys)-i))

			break
		}

		g := groups[k]
		lines = append(lines, fmt.Sprintf("%s ×%d: exit %d, signal %s, %d-%d ms (%s the %d ms hook deadline), stderr %q (first: call %d)",
			k.reason, len(g.calls), k.exit, k.signal, g.min.Milliseconds(), g.max.Milliseconds(),
			[]string{"before", "at or after"}[k.late], hook.LocalDeadline.Milliseconds(), k.stderr, slices.Min(g.calls)))
	}

	return lines
}

// concurrencySample accepts only fixed failure kinds. Of a hook that exits non-zero without one, it keeps how
// the process ended.
func concurrencySample(s sample) ([]time.Duration, error) {
	reason := ""
	for line := range bytes.Lines(s.Stderr) {
		if !bytes.HasPrefix(line, []byte(`{"hook_failure":`)) && !bytes.HasPrefix(line, []byte(`{"cause":`)) {
			continue
		}
		var v struct {
			Kind  string `json:"hook_failure"`
			Cause string `json:"cause"`
		}
		if reason != "" || len(line) > 128 || json.Unmarshal(line, &v) != nil {
			return nil, errors.New("malformed hook failure telemetry")
		}
		switch v.Kind {
		case "input_invalid", "input_too_large", "policy_missing", "policy_invalid", "compiled_cache_corrupt", "log_not_writable", "state_unreadable", "evaluator_panic", "deadline_exceeded":
			reason = v.Kind
		default:
			return nil, errors.New("unknown hook failure kind")
		}
		switch {
		case v.Cause == "":
		case v.Cause == "lock_timeout" && v.Kind == "log_not_writable": // events/.lock not taken within the budget
			reason += "/" + v.Cause
		default:
			return nil, errors.New("unknown hook failure cause")
		}
	}
	h, err := parseHolds(s.Stderr)
	if err != nil && !errors.Is(err, errNoHoldLine) {
		return h, err
	}
	if reason == "" && s.Exit != 0 {
		return h, &hookFailure{reason: "unknown", cause: err, end: &hookEndState{Exit: s.Exit, Elapsed: sampleTime(s), Stderr: stderrTail(s.Stderr)}}
	}
	if reason != "" {
		return h, &hookFailure{reason: reason, cause: err}
	}
	return h, err
}

// failureSummary correlates failures with missing records, including silent or uninstrumented exits.
func failureSummary(rep concurrencyReport) string {
	all, missing := map[string]int{}, map[string]int{}
	for _, reason := range rep.Failures {
		all[reason]++
	}
	for n := range rep.Workers * rep.Calls {
		if rep.logScan.Calls[toolUseID(n)] != 0 {
			continue
		}
		missing[cmp.Or(rep.Failures[n], "unknown")]++
	}
	return "hook failures " + reasonCounts(all) + "; missing records " + reasonCounts(missing)
}

func reasonCounts(counts map[string]int) string {
	parts := make([]string, 0, len(counts))
	for reason, n := range counts {
		parts = append(parts, fmt.Sprintf("%s=%d", reason, n))
	}
	slices.Sort(parts)
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}
