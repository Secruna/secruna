// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// recorder is a fake process end: it keeps what was written and every exit
// code, so that a test can count the answers.
type recorder struct {
	stdout, stderr bytes.Buffer
	exits          chan int
}

func newRecorder() (*recorder, *output) {
	rec := &recorder{exits: make(chan int, 16)}

	return rec, &output{stdout: &rec.stdout, stderr: &rec.stderr, exit: func(code int) { rec.exits <- code }}
}

// codes returns the exit codes recorded so far.
func (r *recorder) codes() []int {
	var out []int

	for {
		select {
		case code := <-r.exits:
			out = append(out, code)
		default:
			return out
		}
	}
}

func validArgs() []string {
	return []string{"--client", "claude-code", "--event", "PreToolUse", "--home", testHome}
}

func deadlineMessage() string {
	return failClosedText + "\n"
}

// TestWatchdogAnswersOnceWhenTheMainGoroutineStalls is criterion 3 without a
// clock: the pipeline blocks, the deadline fires, the watchdog answers, and the
// main goroutine, released afterwards, writes nothing.
func TestWatchdogAnswersOnceWhenTheMainGoroutineStalls(t *testing.T) {
	t.Parallel()

	rec, out := newRecorder()
	deadline, release, done := make(chan time.Time), make(chan struct{}), make(chan struct{})

	go func() {
		defer close(done)

		run(validArgs(), out, deadline, func(Invocation) answer {
			<-release

			return answer{stdout: "{\"late\":true}\n", code: 0}
		})
	}()

	deadline <- time.Time{}

	if code := <-rec.exits; code != exitFailClosed {
		t.Fatalf("watchdog exit code = %d, want %d", code, exitFailClosed)
	}

	close(release)
	<-done

	if codes := rec.codes(); len(codes) != 0 {
		t.Errorf("a second exit happened after the watchdog's: %v", codes)
	}

	if got := rec.stderr.String(); got != deadlineMessage() {
		t.Errorf("stderr = %q, want exactly %q", got, deadlineMessage())
	}

	if rec.stdout.Len() != 0 {
		t.Errorf("stdout = %q, want nothing: the late answer of the main goroutine must not be written", rec.stdout.String())
	}
}

// blockedWriter is a pipe that the client does not drain: a write blocks until
// release is closed.
type blockedWriter struct {
	entered chan struct{}
	release chan struct{}
}

func (w blockedWriter) Write(p []byte) (int, error) {
	close(w.entered)
	<-w.release

	return len(p), nil
}

// TestWatchdogEndsTheProcessWhileTheMainAnswerIsBlockedInAWrite: the main
// goroutine holds the output mutex in a write that does not return. The
// deadline must still end the process, fail closed, and exactly once (SEC-22).
func TestWatchdogEndsTheProcessWhileTheMainAnswerIsBlockedInAWrite(t *testing.T) {
	t.Parallel()

	rec, out := newRecorder()
	w := blockedWriter{entered: make(chan struct{}), release: make(chan struct{})}
	out.stdout = w
	deadline, done := make(chan time.Time), make(chan struct{})

	go func() {
		defer close(done)

		run(validArgs(), out, deadline, func(Invocation) answer { return answer{stdout: "{}\n", code: 0} })
	}()

	<-w.entered
	deadline <- time.Time{}

	if code := <-rec.exits; code != exitFailClosed {
		t.Fatalf("exit code while the main write is blocked = %d, want %d", code, exitFailClosed)
	}

	close(w.release)
	<-done

	if codes := rec.codes(); len(codes) != 0 {
		t.Errorf("a second exit happened after the watchdog's: %v", codes)
	}
}

// TestWatchdogKeepsAWrittenAnswer: the deadline fires while the maintenance after a whole answer still runs. The
// watchdog ends the process with the code of that answer: another code would turn a decision that the client has
// and the log records into a block without a message.
func TestWatchdogKeepsAWrittenAnswer(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		answer answer
		want   int
	}{
		"no objection":              {answer: answer{}, want: 0},
		"answer on standard output": {answer: answer{stdout: "{}\n"}, want: 0},
		"another code":              {answer: answer{stderr: "note\n", code: 1}, want: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec, out := newRecorder()
			out.maintenanceDeadline = make(chan time.Time) // never: only the watchdog can end the process
			deadline, entered, release, done := make(chan time.Time), make(chan struct{}), make(chan struct{}), make(chan struct{})
			a := tc.answer
			a.after = func() { close(entered); <-release }

			go func() {
				defer close(done)

				run(validArgs(), out, deadline, func(Invocation) answer { return a })
			}()

			<-entered
			deadline <- time.Time{}

			if code := <-rec.exits; code != tc.want {
				t.Errorf("exit code = %d, want %d of the written answer", code, tc.want)
			}

			close(release)
			<-done

			if codes := rec.codes(); len(codes) != 0 {
				t.Errorf("a second exit happened after the watchdog's: %v", codes)
			}
			if rec.stdout.String() != tc.answer.stdout || rec.stderr.String() != tc.answer.stderr {
				t.Errorf("output = (%q, %q), want the answer only", rec.stdout.String(), rec.stderr.String())
			}
		})
	}
}

// TestMainGoroutineAnswersFirstAndTheWatchdogStaysSilent is the other order:
// the answer is out, then the deadline fires.
func TestMainGoroutineAnswersFirstAndTheWatchdogStaysSilent(t *testing.T) {
	t.Parallel()

	rec, out := newRecorder()

	run(validArgs(), out, nil, func(Invocation) answer { return answer{stdout: "{}\n", code: 0} })

	fired := make(chan time.Time, 1)
	fired <- time.Time{}
	out.watchdog(fired)

	if codes := rec.codes(); !slices.Equal(codes, []int{0}) {
		t.Errorf("exit codes = %v, want exactly [0]", codes)
	}

	if got := rec.stdout.String(); got != "{}\n" {
		t.Errorf("stdout = %q, want %q", got, "{}\n")
	}

	if rec.stderr.Len() != 0 {
		t.Errorf("stderr = %q, want nothing", rec.stderr.String())
	}
}

// TestOnlyOneOfManyConcurrentAnswersIsWritten: the output mutex of
// guard-runtime §9.1. Whoever takes it first writes a whole answer; nobody
// else writes anything.
func TestOnlyOneOfManyConcurrentAnswersIsWritten(t *testing.T) {
	t.Parallel()

	rec, out := newRecorder()
	answers := []answer{
		{stdout: "{\"a\":1}\n", code: 0},
		{stderr: deadlineMessage(), code: exitFailClosed},
		{stdout: "{\"b\":2}\n", code: 0},
	}

	var (
		wg   sync.WaitGroup
		wins = make(chan int, 64)
	)

	for i := range 64 {
		wg.Go(func() {
			if out.deliver(answers[i%len(answers)]) {
				wins <- i % len(answers)
			}
		})
	}

	wg.Wait()
	close(wins)

	var winners []int
	for w := range wins {
		winners = append(winners, w)
	}

	if len(winners) != 1 {
		t.Fatalf("%d goroutines delivered an answer, want exactly 1", len(winners))
	}

	want := answers[winners[0]]

	if codes := rec.codes(); !slices.Equal(codes, []int{want.code}) {
		t.Errorf("exit codes = %v, want exactly [%d]", codes, want.code)
	}

	if rec.stdout.String() != want.stdout || rec.stderr.String() != want.stderr {
		t.Errorf("output = (%q, %q), want the winner's whole answer (%q, %q)",
			rec.stdout.String(), rec.stderr.String(), want.stdout, want.stderr)
	}
}

// TestPanicIsRecoveredAsEvaluatorPanic: a panic in the pipeline ends in failure
// kind evaluator_panic, fails closed and does not echo the panic value.
func TestPanicIsRecoveredAsEvaluatorPanic(t *testing.T) {
	t.Parallel()

	const canary = "canary-value-from-the-payload"

	for name, pipeline := range map[string]func(Invocation) answer{
		"panic with a string": func(Invocation) answer { panic(canary) },
		"panic with an error": func(Invocation) answer { panic(errors.New(canary)) },
		"nil pipeline":        nil,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec, out := newRecorder()

			run(validArgs(), out, nil, pipeline)

			if codes := rec.codes(); !slices.Equal(codes, []int{exitFailClosed}) {
				t.Errorf("exit codes = %v, want exactly [%d]", codes, exitFailClosed)
			}

			if want := failClosedText + "\n"; rec.stderr.String() != want {
				t.Errorf("stderr = %q, want exactly %q", rec.stderr.String(), want)
			}

			if rec.stdout.Len() != 0 {
				t.Errorf("stdout = %q, want nothing", rec.stdout.String())
			}

			if strings.Contains(rec.stderr.String(), canary) {
				t.Errorf("stderr echoes the panic value: %q", rec.stderr.String())
			}
		})
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

// TestAnAnswerThatCannotBeWrittenFailsClosed: an answer whose bytes did not
// reach the client must not exit with the code that means "no objection".
func TestAnAnswerThatCannotBeWrittenFailsClosed(t *testing.T) {
	t.Parallel()

	for name, a := range map[string]answer{
		"stdout": {stdout: "{}\n", code: 0},
		"stderr": {stderr: "note\n", code: 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec, out := newRecorder()
			out.stdout, out.stderr = brokenWriter{}, brokenWriter{}

			if !out.deliver(a) {
				t.Fatal("deliver = false, want true for the first answer")
			}

			if codes := rec.codes(); !slices.Equal(codes, []int{exitFailClosed}) {
				t.Errorf("exit codes = %v, want exactly [%d]", codes, exitFailClosed)
			}
		})
	}
}

// pieceWriter is a stream that takes at most step bytes per write and refuses
// every byte after room. A write that takes less than it was given returns err.
type pieceWriter struct {
	got        bytes.Buffer
	step, room int
	err        error
}

func (w *pieceWriter) Write(p []byte) (int, error) {
	n := min(len(p), w.step, w.room)
	w.room -= n
	w.got.Write(p[:n])

	if n < len(p) {
		return n, w.err
	}

	return n, nil
}

// TestAShortWriteIsCompleted: a stream that takes the answer in pieces still
// gets the whole answer once, with the code of the answer (SEC-22).
func TestAShortWriteIsCompleted(t *testing.T) {
	t.Parallel()

	for name, err := range map[string]error{"with an error": io.ErrShortWrite, "without an error": nil} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec, out := newRecorder()
			stdout, stderr := &pieceWriter{step: 3, room: 1 << 10, err: err}, &pieceWriter{step: 3, room: 1 << 10, err: err}
			out.stdout, out.stderr = stdout, stderr
			a := answer{stdout: `{"permission":"allow"}` + "\n", stderr: "a note\n"}

			out.deliver(a)

			if codes := rec.codes(); !slices.Equal(codes, []int{0}) {
				t.Errorf("exit codes = %v, want exactly [0]", codes)
			}

			if stdout.got.String() != a.stdout || stderr.got.String() != a.stderr {
				t.Errorf("output = (%q, %q), want the whole answer (%q, %q)", stdout.got.String(), stderr.got.String(), a.stdout, a.stderr)
			}
		})
	}
}

// TestAnAnswerCutInTheMiddleFailsClosed: bytes that are out cannot be taken
// back. When the rest cannot follow, the process says so on standard error, in
// place of the answer's own note, exits fail closed and runs no later work.
func TestAnAnswerCutInTheMiddleFailsClosed(t *testing.T) {
	t.Parallel()

	for name, err := range map[string]error{"with an error": errors.New("write failed"), "without an error": nil} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec, out := newRecorder()
			stdout := &pieceWriter{step: 4, room: 10, err: err}
			out.stdout = stdout

			out.deliver(answer{stdout: `{"permission":"allow"}` + "\n", stderr: "a note\n", after: func() {
				t.Error("the work after the answer ran although the answer is not out")
			}})

			if codes := rec.codes(); !slices.Equal(codes, []int{exitFailClosed}) {
				t.Errorf("exit codes = %v, want exactly [%d]", codes, exitFailClosed)
			}

			if got := stdout.got.String(); got != `{"permissi` {
				t.Errorf("stdout = %q, want only the bytes the stream took, each once", got)
			}

			if got := rec.stderr.String(); got != failClosedText+"\n" {
				t.Errorf("stderr = %q, want exactly %q", got, failClosedText+"\n")
			}
		})
	}
}

// miscountingWriter reports a fixed count and error, whatever it is given.
type miscountingWriter struct {
	count int
	err   error
}

func (w miscountingWriter) Write([]byte) (int, error) { return w.count, w.err }

// TestAStreamThatCannotBeTrustedFailsClosed: a count outside the text, or an
// error with the whole text, is not a delivered answer.
func TestAStreamThatCannotBeTrustedFailsClosed(t *testing.T) {
	t.Parallel()

	for name, w := range map[string]miscountingWriter{
		"more than given":         {count: 4},
		"less than nothing":       {count: -1},
		"everything and an error": {count: 3, err: errors.New("write failed")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec, out := newRecorder()
			out.stdout = w

			out.deliver(answer{stdout: "{}\n"})

			if codes := rec.codes(); !slices.Equal(codes, []int{exitFailClosed}) {
				t.Errorf("exit codes = %v, want exactly [%d]", codes, exitFailClosed)
			}
		})
	}
}

// TestLocalDeadline pins the deadline of SEC-22 and guard-runtime §2.2 step 0.
func TestLocalDeadline(t *testing.T) {
	t.Parallel()

	if LocalDeadline != 2000*time.Millisecond {
		t.Fatalf("LocalDeadline = %v, want 2s", LocalDeadline)
	}
}

// helperReport is the file a helper process reports to, in its working directory. A
// file and not an inherited descriptor: exec.Cmd.ExtraFiles is not supported on Windows.
const helperReport = "report"

// helperProcess returns the command that runs one helper test of this binary in a
// child process with its own working directory, and the path of its report.
func helperProcess(ctx context.Context, t *testing.T, helper, arg string) (cmd *exec.Cmd, report string) {
	t.Helper()

	self, err := os.Executable()
	if err != nil {
		t.Fatalf("path of the test binary: %v", err)
	}
	cmd = exec.CommandContext(ctx, self, "-test.run=^"+helper+"$", "--", arg)
	cmd.Dir = t.TempDir()

	return cmd, filepath.Join(cmd.Dir, helperReport)
}

// writeReport writes the report of a helper process.
func writeReport(values ...any) {
	_ = os.WriteFile(helperReport, []byte(fmt.Sprintln(values...)), 0o600)
}

// readReport reads the values of a helper process that has ended.
func readReport(path string, values ...any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	_, err = fmt.Sscan(string(raw), values...)

	return err
}

const (
	limitsHelperArg = "secruna-runtime-limits-helper"

	// The values of guard-runtime §2.1 rule 4, written out so that a changed constant fails too.
	wantMemoryLimit = 32 << 20
	wantGCPercent   = 400
)

// TestMainSetsTheRuntimeLimitsAtEntry: Main sets the soft memory limit and the GC
// percent of guard-runtime §2.1 rule 4 before the pipeline reads its input. The
// child reads both through runtime/metrics, which changes neither, and reports
// them only once they hold; a Main that sets neither ends through the watchdog
// without a report.
func TestMainSetsTheRuntimeLimitsAtEntry(t *testing.T) {
	t.Parallel()

	// stdin stays open, so the pipeline cannot answer before the report.
	input, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = input.Close() }()
	defer func() { _ = writer.Close() }()

	cmd, report := helperProcess(t.Context(), t, "TestRuntimeLimitsHelper", limitsHelperArg)
	// The defaults of the child, so that only Main can change them.
	cmd.Env = append(cmd.Environ(), "GOGC=100", "GOMEMLIMIT=off")
	cmd.Stdin = input
	runErr := cmd.Run()

	var limit, percent uint64
	if err := readReport(report, &limit, &percent); err != nil {
		t.Fatalf("no report of the runtime limits from the child (%v): %v (Main did not set them)", runErr, err)
	}
	if limit != wantMemoryLimit || percent != wantGCPercent {
		t.Errorf("runtime limits after entry = (%d bytes, GOGC %d), want (%d bytes, GOGC %d)", limit, percent, wantMemoryLimit, wantGCPercent)
	}
}

// TestRuntimeLimitsHelper is the child process of the test above and does
// nothing in an ordinary run.
func TestRuntimeLimitsHelper(t *testing.T) {
	if !slices.Contains(os.Args, limitsHelperArg) {
		return
	}

	go func() {
		samples := []metrics.Sample{{Name: "/gc/gomemlimit:bytes"}, {Name: "/gc/gogc:percent"}}
		for {
			metrics.Read(samples)
			if samples[0].Value.Uint64() == wantMemoryLimit && samples[1].Value.Uint64() == wantGCPercent {
				writeReport(samples[0].Value.Uint64(), samples[1].Value.Uint64())
				os.Exit(0)
			}
			runtime.Gosched()
		}
	}()

	Main(validArgs(), func(string) string { return "" }, "test")
	t.Fatal("Main returned instead of exiting")
}

const stallHelperArg = "secruna-stalled-hook-helper"

// TestProductionMainDeadline exercises the timer wired by Main, rather than
// supplying run with a timer from the test (guard-runtime §9.1; SEC-22).
// This is a process integration test; unit tests above use injected channels.
func TestProductionMainDeadline(t *testing.T) {
	// Keep stdin open without sending EOF. The production pipeline blocks in
	// its first read, so only Main's watchdog can produce the expected answer.
	input, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = input.Close() }()
	defer func() { _ = writer.Close() }()

	// Bound a broken timer or a disconnected deadline channel independently
	// of the production constant. Cancellation is a test failure, never a pass.
	// It includes the start of the child, so it is wide; the 2.1 s bound below
	// starts at the entry into Main.
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	cmd, report := helperProcess(ctx, t, "TestProductionMainHelper", "secruna-production-main-helper")
	var stdout, stderr bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = input, &stdout, &stderr
	spawn := time.Now()
	err = cmd.Run()
	exited := time.Now()
	// The child reports entry into Main after Go's package initializers and
	// the test runner. Preserve the separate spawn-to-exit measurement too.
	var entry int64
	readyErr := readReport(report, &entry)
	elapsed := exited.Sub(time.Unix(0, entry))
	wall := exited.Sub(spawn)
	if readyErr != nil {
		t.Fatalf("reading Main entry timestamp: %v", readyErr)
	}
	if ctx.Err() != nil {
		t.Fatalf("production hook did not exit before the independent 6s safety timeout: %v", err)
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != exitFailClosed {
		t.Fatalf("production hook: err = %v, want exit code %d", err, exitFailClosed)
	}
	if stdout.Len() != 0 || stderr.String() != deadlineMessage() {
		t.Errorf("output = (%q, %q), want exactly one watchdog answer (%q, %q)",
			stdout.String(), stderr.String(), "", deadlineMessage())
	}
	if elapsed < 2*time.Second || elapsed > 2100*time.Millisecond {
		t.Errorf("production Main entry to exit = %v, want between 2s and 2.1s", elapsed)
	}
	t.Logf("production Main: exit code %d, one watchdog answer, entry to exit %v, process wall time %v", exit.ExitCode(), elapsed, wall)
}

// TestProductionMainHelper calls the unchanged production entry point. There
// is no test timer or substituted deadline channel in the child process.
func TestProductionMainHelper(t *testing.T) {
	if !slices.Contains(os.Args, "secruna-production-main-helper") {
		return
	}
	writeReport(time.Now().UnixNano())
	Main(validArgs(), func(string) string { return "" }, "test")
	t.Fatal("Main returned instead of exiting through the watchdog")
}

// TestStalledHookProcessAnswersOnceWithinTheDeadline is criterion 3 as the
// client sees it: a real process whose main goroutine sleeps beyond the
// deadline, the real timer and the real os.Exit. The tight bound starts when
// the helper arms its timer; process startup under load is measured separately.
// The logic is covered without a clock by the tests above.
//
// Not parallel: it runs before the parallel tests of this package start, so
// that the 100 ms margin is not shared with the go list and go build runs of
// the structure tests.
func TestStalledHookProcessAnswersOnceWithinTheDeadline(t *testing.T) {
	cmd, report := helperProcess(t.Context(), t, "TestStalledHookHelper", stallHelperArg)

	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr

	start := time.Now()
	err := cmd.Run()
	elapsed := time.Since(start)

	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != exitFailClosed {
		t.Fatalf("stalled hook: err = %v, want exit code %d", err, exitFailClosed)
	}

	if got := stderr.String(); got != deadlineMessage() {
		t.Errorf("stderr = %q, want exactly one answer %q", got, deadlineMessage())
	}

	if stdout.Len() != 0 {
		t.Errorf("stdout = %q, want nothing", stdout.String())
	}

	var interval time.Duration
	if err := readReport(report, &interval); err != nil {
		t.Fatalf("reading the helper's timer-to-exit interval: %v", err)
	}
	if interval < LocalDeadline || interval > 2100*time.Millisecond {
		t.Errorf("timer to exit took %v, want between %v and 2.1s", interval, LocalDeadline)
	}
	if elapsed < LocalDeadline || elapsed >= 3*LocalDeadline {
		t.Errorf("process wall time = %v, want at least %v and less than %v", elapsed, LocalDeadline, 3*LocalDeadline)
	}

	t.Logf("stalled hook: exit code %d, timer to exit %v, process wall time %v", exit.ExitCode(), interval, elapsed)
}

// TestStalledHookHelper is the child process of the test above and does
// nothing in an ordinary run.
func TestStalledHookHelper(t *testing.T) {
	if !slices.Contains(os.Args, stallHelperArg) {
		return
	}

	// The report file carries the timing, so stderr still contains exactly one answer.
	start := time.Now()
	deadline := time.NewTimer(LocalDeadline)
	out := &output{stdout: os.Stdout, stderr: os.Stderr, exit: func(code int) {
		writeReport(int64(time.Since(start)))
		os.Exit(code)
	}}

	run(validArgs(), out, deadline.C, func(Invocation) answer {
		time.Sleep(3 * LocalDeadline)

		return answer{stdout: "{\"late\":true}\n", code: 0}
	})

	t.Fatal("the stalled hook returned instead of exiting through the watchdog")
}
