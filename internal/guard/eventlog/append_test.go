// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/schema"
)

const testChainID = "0190f3a2-7b1c-7d4e-8f00-0123456789ab"

// day returns 12:00 UTC of 2026-11-<d>.
func day(d int) time.Time { return time.Date(2026, 11, d, 12, 0, 0, 0, time.UTC) }

// testClock is the injected clock and id source of a test log.
type testClock struct {
	mu   sync.Mutex
	now  time.Time
	proc int
	ids  atomic.Int64
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.now
}

func (c *testClock) set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.now = t
}

// NewID returns "evt_" and 26 decimal digits (valid Crockford base-32): the process and a counter.
func (c *testClock) NewID() string {
	return fmt.Sprintf("evt_%06d%020d", c.proc, c.ids.Add(1))
}

// openLog opens a log in home with a test clock at day 24; mod changes the config.
func openLog(t *testing.T, home string, clk *testClock, mod func(*Config)) *Log {
	t.Helper()

	cfg := Config{
		Home: home, ChainID: testChainID, OS: "linux", Version: "0.1.0-test",
		Now: clk.Now, NewID: clk.NewID,
	}
	if mod != nil {
		mod(&cfg)
	}

	l, err := Open(cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	return l
}

// record returns a guard.error record of code at ts, built outside the lock as §8.5 step 1 says.
func record(t testing.TB, clk *testClock, ts time.Time, code string) event.Record {
	t.Helper()

	rec, err := event.NewError(event.Envelope{ID: clk.NewID(), TS: ts, Version: "0.1.0-test"}, schema.EventError{Code: code})
	if err != nil {
		t.Fatalf("NewError: %v", err)
	}

	return rec
}

func mustAppend(t *testing.T, l *Log, clk *testClock, ts time.Time, code string) {
	t.Helper()

	if err := l.Append(t.Context(), record(t, clk, ts, code)); err != nil {
		t.Fatalf("Append %s: %v", code, err)
	}
}

// lines returns the records of one daily file of home, decoded.
func lines(t *testing.T, home, file string) []schema.Event {
	t.Helper()

	b, err := os.ReadFile(filepath.Join(home, "events", file))
	if err != nil {
		t.Fatalf("read %s: %v", file, err)
	}

	var out []schema.Event

	for line := range bytes.Lines(b) {
		var ev schema.Event
		if err := json.Unmarshal(line, &ev); err != nil {
			t.Fatalf("%s: line %d does not parse: %v", file, len(out)+1, err)
		}

		out = append(out, ev)
	}

	return out
}

type testHead struct {
	ChainID   string `json:"chain_id"`
	Seq       int64  `json:"seq"`
	Hash      string `json:"hash"`
	File      string `json:"file"`
	OffsetEnd int64  `json:"offset_end"`
	TS        string `json:"ts"`
}

func readHead(t *testing.T, home string) testHead {
	t.Helper()

	b, err := os.ReadFile(filepath.Join(home, "state", "chain-head.json"))
	if err != nil {
		t.Fatalf("read head: %v", err)
	}

	var h testHead
	if err := json.Unmarshal(b, &h); err != nil {
		t.Fatalf("head does not parse: %v", err)
	}

	return h
}

func verifyIntact(t *testing.T, home string, records int) Report {
	t.Helper()

	rep, err := Verify(t.Context(), home)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}

	if !rep.Intact() || rep.Records != records {
		t.Fatalf("Verify = %q (intact %v, %d records), want intact with %d records", rep, rep.Intact(), rep.Records, records)
	}

	return rep
}

// TestAppendWritesHeadAndOffset: records go to the file of their UTC date, the head names the last
// one with offset_end equal to the file size, chain_id and os are on the first record of the file
// only, and the files have the modes of SEC-30.
func TestAppendWritesHeadAndOffset(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, nil)

	for _, code := range []string{"test.a", "test.b", "test.c"} {
		mustAppend(t, l, clk, day(24), code)
	}

	recs := lines(t, home, "2026-11-24.jsonl")
	if len(recs) != 3 {
		t.Fatalf("%d records in the daily file, want 3", len(recs))
	}

	for i, r := range recs {
		if r.Seq != int64(i+1) || r.Error == nil || r.Error.Code != []string{"test.a", "test.b", "test.c"}[i] {
			t.Errorf("record %d: seq %d, error %+v", i+1, r.Seq, r.Error)
		}
	}

	if recs[0].ChainID != testChainID || recs[0].OS != "linux" || recs[1].ChainID != "" || recs[1].OS != "" {
		t.Errorf("chain_id/os: first %q/%q, second %q/%q; want them on the first record only",
			recs[0].ChainID, recs[0].OS, recs[1].ChainID, recs[1].OS)
	}

	info, err := os.Stat(filepath.Join(home, "events", "2026-11-24.jsonl"))
	if err != nil {
		t.Fatal(err)
	}

	want := testHead{ChainID: testChainID, Seq: 3, Hash: recs[2].Hash, File: "2026-11-24.jsonl", OffsetEnd: info.Size(), TS: recs[2].TS}
	if got := readHead(t, home); got != want {
		t.Errorf("head = %+v, want %+v", got, want)
	}

	if runtime.GOOS != "windows" {
		for path, mode := range map[string]os.FileMode{
			"events": 0o700, "state": 0o700, "events/2026-11-24.jsonl": 0o600, "state/chain-head.json": 0o600,
		} {
			info, err := os.Stat(filepath.Join(home, path))
			if err != nil || info.Mode().Perm() != mode {
				t.Errorf("%s: mode %v (%v), want %v", path, info.Mode().Perm(), err, mode)
			}
		}
	}

	verifyIntact(t, home, 3)
}

// TestAppendDayChange: a record of a later UTC date opens a new daily file that starts with
// chain_id and os; the chain continues across files; the old file is fsynced once.
func TestAppendDayChange(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, nil)

	var syncs atomic.Int32

	l.sync = func(*os.File) error { syncs.Add(1); return nil }

	mustAppend(t, l, clk, day(24), "test.a")
	mustAppend(t, l, clk, day(24), "test.b")

	if n := syncs.Load(); n != 0 {
		t.Errorf("%d fsyncs without a day change and without strict, want 0", n)
	}

	mustAppend(t, l, clk, day(25).Add(-11*time.Hour), "test.c") // 01:00 UTC of the 25th

	if n := syncs.Load(); n != 1 {
		t.Errorf("%d fsyncs after a day change, want 1", n)
	}

	next := lines(t, home, "2026-11-25.jsonl")
	if len(next) != 1 || next[0].Seq != 3 || next[0].ChainID != testChainID || next[0].OS != "linux" {
		t.Fatalf("new daily file = %+v, want one record of seq 3 with chain_id and os", next)
	}

	if prev := lines(t, home, "2026-11-24.jsonl"); next[0].PrevHash != prev[1].Hash {
		t.Errorf("prev_hash of the first record of the new file is not the hash of the last of the old one")
	}

	if h := readHead(t, home); h.File != "2026-11-25.jsonl" || h.Seq != 3 {
		t.Errorf("head = %+v, want file 2026-11-25.jsonl seq 3", h)
	}

	verifyIntact(t, home, 3)
}

// TestAppendDayChangeFlushesOutsideLock: at a day change the previous daily file is fsynced
// before the lock is taken, so the lock is not held for flushing a day of records (NFR-3.5).
// Only when another writer appended to that file after the flush does the fsync under the lock
// (§8.5 step 3) run again, so no record of the old day is left unflushed.
func TestAppendDayChangeFlushesOutsideLock(t *testing.T) {
	t.Parallel()

	for _, interleaved := range []bool{false, true} {
		t.Run(fmt.Sprintf("interleaved=%t", interleaved), func(t *testing.T) {
			t.Parallel()

			home := t.TempDir()
			clk := &testClock{now: day(24)}
			l := openLog(t, home, clk, nil)
			other := openLog(t, home, clk, nil)

			mustAppend(t, l, clk, day(24), "test.a")

			var locked []bool

			l.sync = func(*os.File) error {
				lk, err := fslock.Acquire(t.Context(), filepath.Join(home, "events", ".lock"),
					fslock.Options{Budget: time.Nanosecond, Sleep: func(time.Duration) {}})
				if err == nil {
					_ = lk.Release()
				}

				locked = append(locked, err != nil)
				if interleaved && len(locked) == 1 {
					mustAppend(t, other, clk, day(24), "test.b") // lands after the flush
				}

				return nil
			}

			mustAppend(t, l, clk, day(25), "test.c")

			want := []bool{false}
			if interleaved {
				want = []bool{false, true}
			}

			if !slices.Equal(locked, want) {
				t.Errorf("fsyncs under the lock = %v, want %v", locked, want)
			}

			records := 2
			if interleaved {
				records = 3
			}

			verifyIntact(t, home, records)
		})
	}
}

// A recovered tail can reuse the old sequence and byte count with different content.
func TestAppendDayChangeReflushesRewrittenTail(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, nil)
	other := openLog(t, home, clk, nil)
	mustAppend(t, l, clk, day(24), "test.a")
	first := readHead(t, home)
	mustAppend(t, l, clk, day(24), "test.b")
	before := readHead(t, home)
	var locked []bool
	l.sync = func(*os.File) error {
		lk, err := fslock.Acquire(t.Context(), filepath.Join(home, "events", ".lock"),
			fslock.Options{Budget: time.Nanosecond, Sleep: func(time.Duration) {}})
		if err == nil {
			if len(locked) == 0 {
				// Simulate a lost head and tail, then let another writer recover and replace it.
				err = errors.Join(os.Truncate(filepath.Join(home, "events", before.File), first.OffsetEnd),
					os.Remove(filepath.Join(home, "state", "chain-head.json")))
			}
			err = errors.Join(err, lk.Release())
			if err != nil {
				t.Fatal(err)
			}
		} else if !errors.Is(err, fslock.ErrTimeout) {
			t.Fatal(err)
		}
		locked = append(locked, err != nil)
		if len(locked) == 1 {
			mustAppend(t, other, clk, day(24), "test.c")
			after := readHead(t, home)
			if after.File != before.File || after.OffsetEnd != before.OffsetEnd || after.Seq != before.Seq || after.Hash == before.Hash {
				t.Fatal("replacement must change the hash but preserve file, size and sequence")
			}
		}
		return nil
	}
	mustAppend(t, l, clk, day(25), "test.d")
	if want := []bool{false, true}; !slices.Equal(locked, want) {
		t.Errorf("fsyncs under the lock = %v, want %v after tail replacement", locked, want)
	}
	verifyIntact(t, home, 3)
}

// TestAppendDurabilityStrict: with log.durability strict every append fsyncs the log file, after
// the lock is released; without it no append fsyncs.
func TestAppendDurabilityStrict(t *testing.T) {
	t.Parallel()

	for _, strict := range []bool{false, true} {
		t.Run(strconv.FormatBool(strict), func(t *testing.T) {
			t.Parallel()

			home := t.TempDir()
			clk := &testClock{now: day(24)}
			l := openLog(t, home, clk, func(c *Config) { c.Strict = strict })

			var syncs int

			l.sync = func(*os.File) error {
				syncs++

				lk, err := fslock.Acquire(t.Context(), filepath.Join(home, "events", ".lock"),
					fslock.Options{Sleep: func(time.Duration) { t.Error("fsync ran while the lock was held") }})
				if err == nil {
					_ = lk.Release()
				}

				return nil
			}

			for range 3 {
				mustAppend(t, l, clk, day(24), "test.a")
			}

			if want := map[bool]int{false: 0, true: 3}[strict]; syncs != want {
				t.Errorf("%d fsyncs, want %d", syncs, want)
			}
		})
	}
}

// TestAppendLockNotAcquired: a lock held by another writer for the whole budget is failure kind
// log_not_writable, and nothing is written, when the record cannot wait in events/pending either.
func TestAppendLockNotAcquired(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, func(c *Config) { c.Lock.Sleep = func(time.Duration) {} })

	mustAppend(t, l, clk, day(24), "test.a")
	blockPending(t, home)

	held, err := fslock.Acquire(t.Context(), filepath.Join(home, "events", ".lock"), fslock.Options{})
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}

	err = l.Append(t.Context(), record(t, clk, day(24), "test.b"))
	if !errors.Is(err, ErrNotWritable) || !errors.Is(err, fslock.ErrTimeout) || !strings.Contains(err.Error(), FailureKind) {
		t.Errorf("Append under a held lock: %v, want ErrNotWritable", err)
	}

	if err := held.Release(); err != nil {
		t.Fatal(err)
	}

	verifyIntact(t, home, 1)
}

// TestAppendOpenRetentionRange: log.retention_days is 1 to 365; zero is the default 30.
func TestAppendOpenRetentionRange(t *testing.T) {
	t.Parallel()

	for days, ok := range map[int]bool{-1: false, 0: true, 1: true, 30: true, 365: true, 366: false} {
		clk := &testClock{now: day(24)}

		_, err := Open(Config{
			Home: t.TempDir(), ChainID: testChainID, Version: "0.1.0-test", RetentionDays: days,
			Now: clk.Now, NewID: clk.NewID,
		})
		if (err == nil) != ok {
			t.Errorf("Open with retention %d: %v, want ok=%v", days, err, ok)
		}
	}
}

// helperArgs returns the arguments after "--" when the test binary runs as a helper process.
func helperArgs() []string {
	i := slices.Index(os.Args, "--")
	if i < 0 || i+1 >= len(os.Args) || os.Args[i+1] != "eventlog-helper" {
		return nil
	}

	return os.Args[i+2:]
}

// hookPause is the pause of a helper process between two appends: a hook appends once per tool
// call, not in a busy loop. Without it, 16 back-to-back writers saturate the lock and the
// polling back-off of §8.5 starves some of them. The helpers also run with a 30 s lock budget
// (see TestHelperProcess), so a CPU-starved host does not turn the integrity test into a
// wall-time test; the 500 ms production budget is asserted by TestAppendDefaultLockBudget and
// its timeout by TestAppendLockNotAcquired and the fslock unit tests.
const hookPause = 10 * time.Millisecond

// helperLockBudget is the lock budget of a helper process. TestAppendConcurrentProcesses checks
// integrity and hold time (NFR-3.5), not the 500 ms budget: under host load (load average ≈130
// on a shared gate host) the 500 ms budget is exceeded by scheduling delay alone.
const helperLockBudget = 30 * time.Second

// TestAppendDefaultLockBudget: the zero Config.Lock leaves the budget to fslock, whose default
// is the 500 ms of §8.5 step 2.
func TestAppendDefaultLockBudget(t *testing.T) {
	t.Parallel()

	l := openLog(t, t.TempDir(), &testClock{now: day(24)}, nil)

	if l.cfg.Lock.Budget != 0 || l.cfg.Lock.Sleep != nil {
		t.Errorf("zero Config.Lock became %+v, want the zero fslock.Options", l.cfg.Lock)
	}

	if fslock.DefaultBudget != 500*time.Millisecond {
		t.Errorf("fslock.DefaultBudget = %v, want 500ms", fslock.DefaultBudget)
	}
}

// TestAppendBenchlockRecordsHolds: a build with the tag benchlock records one lock hold time per
// append (§8.5); any other build records none.
func TestAppendBenchlockRecordsHolds(t *testing.T) {
	t.Parallel()

	clk := &testClock{now: day(24)}
	l := openLog(t, t.TempDir(), clk, nil)

	for range 3 {
		mustAppend(t, l, clk, day(24), "test.a")
	}

	want := 0
	if benchlockBuild() {
		want = 3
	}

	if len(l.holds) != want || slices.Contains(l.holds, 0) {
		t.Errorf("hold times %v (benchlock build %v), want %d non-zero", l.holds, benchlockBuild(), want)
	}
}

// TestHelperProcess is not a test: it is one writer process of TestAppendConcurrentProcesses.
// Arguments: home, process number, number of records, file for the lock hold times. Every append
// must succeed: a lock timeout is log_not_writable, which refuses an unattended session (SEC-30),
// so it is not retried. The lock budget is helperLockBudget, not the 500 ms default:
// this process measures integrity and hold time, not scheduling delay on a loaded host. Run as
// a test, it returns at once.
func TestHelperProcess(t *testing.T) {
	args := helperArgs()
	if args == nil {
		return
	}

	proc, _ := strconv.Atoi(args[1])
	n, _ := strconv.Atoi(args[2])
	clk := &testClock{now: day(24), proc: proc}
	l := openLog(t, args[0], clk, func(c *Config) { c.Lock = fslock.Options{Budget: helperLockBudget} })
	// Measure in every test build, including those that only log the timings.
	l.recordHolds = true

	for i := range n {
		if err := l.Append(t.Context(), record(t, clk, day(24), "test.p"+strconv.Itoa(proc))); err != nil {
			fmt.Fprintf(os.Stderr, "process %d record %d: %v\n", proc, i, err)
			os.Exit(3)
		}

		time.Sleep(hookPause)
	}

	var b strings.Builder
	for _, d := range l.holds {
		b.WriteString(strconv.FormatInt(int64(d), 10) + "\n")
	}

	if os.WriteFile(args[3], []byte(b.String()), 0o600) != nil {
		os.Exit(4)
	}

	os.Exit(0)
}

// TestAppendConcurrentProcesses: 16 processes append 1,000 records each to one log; the chain
// verifies with 16,000 records (NFR-3.5, acceptance criterion 1); every append gets the lock.
// A benchlock build without -race enforces p99 <= 20 ms and p99.9 <= 100 ms (NFR-3.5, ADR 0038).
// The maximum is reported, not gated. Every other build only logs the
// measured value, because race instrumentation and the packages tested in parallel on the same host
// distort it. Integrity is always checked.
func TestAppendConcurrentProcesses(t *testing.T) {
	// Run without parallel tests in this package while measuring the lock budget.

	const procs, perProc = 16, 1000

	home, out := t.TempDir(), t.TempDir()

	var wg sync.WaitGroup

	errs := make([]error, procs)

	for p := range procs {
		wg.Go(func() {
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestHelperProcess$", "--", "eventlog-helper", //nolint:gosec // G702: the test binary runs itself as the helper.
				home, strconv.Itoa(p+1), strconv.Itoa(perProc), filepath.Join(out, strconv.Itoa(p)))

			var stderr bytes.Buffer

			cmd.Stderr = &stderr
			if err := cmd.Run(); err != nil {
				errs[p] = fmt.Errorf("process %d: %w: %s", p+1, err, stderr.String())
			}
		})
	}

	wg.Wait()

	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}

	t.Log(verifyIntact(t, home, procs*perProc))

	var holds []time.Duration

	for p := range procs {
		f, err := os.Open(filepath.Join(out, strconv.Itoa(p)))
		if err != nil {
			t.Fatal(err)
		}

		sc := bufio.NewScanner(f)
		for sc.Scan() {
			ns, err := strconv.ParseInt(sc.Text(), 10, 64)
			if err != nil || ns <= 0 {
				_ = f.Close()
				t.Fatal("invalid lock hold sample")
			}

			holds = append(holds, time.Duration(ns))
		}

		if err := errors.Join(sc.Err(), f.Close()); err != nil {
			t.Fatal(err)
		}
	}

	if len(holds) != procs*perProc {
		t.Fatalf("%d hold times, want %d", len(holds), procs*perProc)
	}

	slices.Sort(holds)
	// Nearest-rank tail percentiles, matching the concurrency benchmark.
	p50, p99, maxHold := holds[len(holds)/2], holds[(len(holds)*99+99)/100-1], holds[len(holds)-1]
	p999 := holds[(len(holds)*999+999)/1000-1]
	t.Logf("lock hold time: p50 %v, p99 %v, p99.9 %v, max %v", p50, p99, p999, maxHold)

	if !benchlockBuild() || raceBuild {
		t.Log("lock hold percentile bounds not asserted in this build; measure with -tags benchlock without -race")

		return
	}

	if p99 > 20*time.Millisecond {
		t.Errorf("lock hold p99 %v, want at most 20ms (NFR-3.5, ADR 0038)", p99)
	}

	if len(holds) >= 1000 && p999 > 100*time.Millisecond {
		t.Errorf("lock hold p99.9 %v, want at most 100ms (NFR-3.5, ADR 0038)", p999)
	}
}

// TestAppendClockWentBack: a record dated before the head's file is written to the head's file,
// not to the file of its date, because §8.5 step 3 opens a new file only for a later date and
// verification reads the files in date order; the chain stays intact.
func TestAppendClockWentBack(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, nil)

	mustAppend(t, l, clk, day(24), "test.a")
	mustAppend(t, l, clk, day(23), "test.b")

	if got := eventFiles(t, home); !slices.Equal(got, []string{"2026-11-24.jsonl"}) {
		t.Errorf("files %v, want only 2026-11-24.jsonl", got)
	}

	verifyIntact(t, home, 2)
}

// TestAppendClockJumpedForward: after a record with a date far in the future, the records of the
// corrected clock stay in that newest file, because verification reads the files in date order. No
// record is lost: the chain is intact, before and after retention, and a read from the date of a
// record still finds it.
func TestAppendClockJumpedForward(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	clk := &testClock{now: day(28)}
	l := openLog(t, home, clk, func(c *Config) { c.RetentionDays = 1 })

	mustAppend(t, l, clk, day(24), "test.a")
	mustAppend(t, l, clk, day(24).AddDate(73, 0, 0), "test.b")
	mustAppend(t, l, clk, day(28), "test.c")

	if got, want := eventFiles(t, home), []string{"2026-11-24.jsonl", "2099-11-24.jsonl"}; !slices.Equal(got, want) {
		t.Errorf("files %v, want %v", got, want)
	}

	verifyIntact(t, home, 3)

	if deleted, err := l.Prune(t.Context()); err != nil || !slices.Equal(deleted, []string{"2026-11-24.jsonl"}) {
		t.Errorf("Prune = %v, %v; want only 2026-11-24.jsonl deleted", deleted, err)
	}

	verifyIntact(t, home, 2)

	recs, err := Read(t.Context(), home, 2, day(28))
	if err != nil || len(recs) != 1 || !recs[0].TS.Equal(day(28)) {
		t.Errorf("Read from the 28th = %v, %v; want the record of the 28th", recs, err)
	}
}

// TestAppendConcurrentGoroutines: one Log is safe for concurrent appends in one process, the lock
// hold times included: every record is in the chain and has one hold time (run with -race).
func TestAppendConcurrentGoroutines(t *testing.T) {
	t.Parallel()

	const writers, each = 4, 25

	home := t.TempDir()
	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, func(c *Config) { c.Lock.Budget = helperLockBudget })
	l.recordHolds = true

	errs := make(chan error, writers*each)

	for range writers {
		go func() {
			for range each {
				errs <- l.Append(t.Context(), record(t, clk, day(24), "test.a"))
			}
		}()
	}

	for range writers * each {
		if err := <-errs; err != nil {
			t.Errorf("Append: %v", err)
		}
	}

	verifyIntact(t, home, writers*each)

	if n := len(l.Holds()); n != writers*each {
		t.Errorf("%d hold times, want %d", n, writers*each)
	}
}
