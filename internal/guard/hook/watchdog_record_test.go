// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"context"
	"sync/atomic"
	"testing"
	"time"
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
