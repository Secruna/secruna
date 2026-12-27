// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/eventlog"
)

// observeDeadline is a failures value whose rule answers a deadline fail_open (observe) on a
// Cursor permission event, so the answer is visible on standard output, with record as the
// deadline record writing through gate.
func observeDeadline(record failureRecorder, gate *writeGate) *failures {
	f := &failures{}
	f.snapshot.Store(&failureSnapshot{rule: failureRule{observe: true}, client: "cursor", event: "preToolUse"})
	f.recorder.Store(&deadlineRecorder{record: record, gate: gate})
	return f
}

func fired() <-chan time.Time {
	c := make(chan time.Time)
	close(c)
	return c
}

// The watchdog writes its answer before the deadline record starts. This proves write
// ordering only: a client waiting for process exit still waits for the record.
func TestWatchdogRecordsAfterAnswer(t *testing.T) {
	stdout := &bytes.Buffer{}
	var seen string
	var kind FailureKind
	exited := make(chan struct{})
	out := &output{
		stdout: stdout, stderr: &bytes.Buffer{}, exit: func(int) { close(exited) }, recordDeadline: make(chan time.Time),
		failures: observeDeadline(func(_ context.Context, k FailureKind) { seen, kind = stdout.String(), k }, newWriteGate(t.Context())),
	}
	out.watchdog(fired())
	<-exited
	if seen != `{"permission":"allow"}`+"\n" || kind != FailureDeadlineExceeded {
		t.Fatalf("the record ran before the answer was written: stdout at record %q, kind %q", seen, kind)
	}
}

// A record that waits for the log lock (a stalled pipeline may hold it) ends at the record
// deadline: the gate cancels its context, and the process exits.
func TestWatchdogRecordWaitIsBounded(t *testing.T) {
	deadline, entered, exited := make(chan time.Time), make(chan struct{}), make(chan struct{})
	var cancelled atomic.Bool
	gate := newWriteGate(t.Context())
	out := &output{
		stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, exit: func(int) { close(exited) }, recordDeadline: deadline,
		failures: observeDeadline(func(ctx context.Context, _ FailureKind) {
			close(entered)
			<-ctx.Done()
			cancelled.Store(true)
		}, gate),
	}
	go out.watchdog(fired())
	<-entered
	deadline <- time.Time{}
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
		t.Fatal("the process did not exit after the record deadline")
	}
	if !cancelled.Load() {
		t.Fatal("exit came before the record's lock wait ended")
	}
	if gate.write(func(context.Context) error { return nil }) == nil {
		t.Fatal("the write gate is still open after exit")
	}
}

// An append already in progress at the record deadline completes before exit (no cut line).
func TestWatchdogRecordNotCut(t *testing.T) {
	deadline, entered, release, exited := make(chan time.Time), make(chan struct{}), make(chan struct{}), make(chan struct{})
	var finished, cut atomic.Bool
	gate := newWriteGate(t.Context())
	out := &output{
		stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, exit: func(int) { cut.Store(!finished.Load()); close(exited) }, recordDeadline: deadline,
		failures: observeDeadline(func(context.Context, FailureKind) { close(entered); <-release; finished.Store(true) }, gate),
	}
	go out.watchdog(fired())
	<-entered
	deadline <- time.Time{}
	select {
	case <-gate.ctx.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the record deadline did not close the write gate")
	}
	close(release)
	<-exited
	if cut.Load() {
		t.Fatal("exit cut the deadline record")
	}
}

// A fail-closed deadline (enforce) records nothing: there is no observe evidence to write.
func TestWatchdogEnforceRecordsNothing(t *testing.T) {
	exited := make(chan struct{})
	f := observeDeadline(func(context.Context, FailureKind) { t.Error("enforce wrote an observe record") }, newWriteGate(t.Context()))
	f.snapshot.Store(&failureSnapshot{rule: failureRule{}, client: "cursor", event: "preToolUse"})
	out := &output{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, exit: func(int) { close(exited) }, recordDeadline: make(chan time.Time), failures: f}
	out.watchdog(fired())
	<-exited
}

// TestDecisionSlot: one guard.decision of a call reaches the log. A write that failed leaves the
// slot to the next writer; a record that is in the log, durable or not, closes it.
func TestDecisionSlot(t *testing.T) {
	for _, tc := range []struct {
		name  string
		first error
		want  error
	}{
		{"written", nil, errDecisionLogged},
		{"written, not durable", eventlog.ErrNotDurable, errDecisionLogged},
		{"not written", eventlog.ErrNotWritable, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newDecisionSlot()
			if err := s.append(t.Context(), func() error { return tc.first }); !errors.Is(err, tc.first) {
				t.Fatalf("first append: %v, want %v", err, tc.first)
			}
			writes := 0
			err := s.append(t.Context(), func() error { writes++; return nil })
			if !errors.Is(err, tc.want) || (writes == 0) != (tc.want != nil) {
				t.Fatalf("second append: %v after %d writes, want %v", err, writes, tc.want)
			}
		})
	}
}

// An append of the pipeline that is in progress at the deadline decides: the deadline record
// waits for it and is refused once it is written, and the wait ends with the record's context.
func TestDecisionSlotWaitsForAppendInProgress(t *testing.T) {
	s, entered, release, first := newDecisionSlot(), make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		first <- s.append(context.Background(), func() error { close(entered); <-release; return nil })
	}()
	<-entered
	errSecond := errors.New("a second record was written")
	refused := func() error { return errSecond }
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.append(ended, refused); !errors.Is(err, context.Canceled) {
		t.Fatalf("append with an ended context: %v, want %v", err, context.Canceled)
	}
	second := make(chan error, 1)
	go func() { second <- s.append(context.Background(), refused) }()
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if err := <-second; !errors.Is(err, errDecisionLogged) {
		t.Fatalf("append after the first one: %v, want %v", err, errDecisionLogged)
	}
}
