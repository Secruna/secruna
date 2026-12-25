// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

type flushWriter struct {
	bytes.Buffer
	flushed bool
	err     error
}

func (w *flushWriter) Flush() error { w.flushed = true; return w.err }

func TestPipelineFlushBeforeMaintenance(t *testing.T) {
	stdout := &flushWriter{}
	stderr := &flushWriter{}
	var order []string
	out := &output{stdout: stdout, stderr: stderr, exit: func(int) { order = append(order, "exit") }, maintenanceDeadline: make(chan time.Time)}
	out.deliver(answer{stdout: "answer", after: func() {
		if !stdout.flushed || !stderr.flushed {
			t.Error("maintenance ran before flush")
		}
		order = append(order, "maintenance")
	}})
	if diff := cmp.Diff([]string{"maintenance", "exit"}, order); diff != "" {
		t.Fatal(diff)
	}
}

func TestPipelineFlushErrorFailsClosed(t *testing.T) {
	stdout := &flushWriter{err: errors.New("flush failed")}
	code := -1
	out := &output{stdout: stdout, stderr: &bytes.Buffer{}, exit: func(c int) { code = c }, maintenanceDeadline: make(chan time.Time)}
	out.deliver(answer{after: func() { t.Error("maintenance after failed flush") }})
	if code != 2 {
		t.Fatalf("exit=%d", code)
	}
}

func TestPipelineMaintenanceBound(_ *testing.T) {
	deadline, entered, release, done := make(chan time.Time), make(chan struct{}), make(chan struct{}), make(chan struct{})
	out := &output{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, maintenanceDeadline: deadline, exit: func(int) { close(done) }}
	go out.deliver(answer{after: func() { close(entered); <-release }})
	<-entered
	deadline <- time.Time{}
	<-done
	close(release)
}

// The maintenance deadline closes the write gate before exit, so an append or
// state write in progress completes and none starts afterwards.
func TestPipelineExitWaitsForMaintenanceWrite(t *testing.T) {
	gate := newWriteGate(t.Context())
	deadline, entered, release, done := make(chan time.Time), make(chan struct{}), make(chan struct{}), make(chan struct{})
	var finished, cut atomic.Bool
	out := &output{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, maintenanceDeadline: deadline, exit: func(int) { cut.Store(!finished.Load()); close(done) }}
	go out.deliver(answer{gate: gate, after: func() {
		_ = gate.write(func(context.Context) error { close(entered); <-release; finished.Store(true); return nil })
	}})
	<-entered
	deadline <- time.Time{}
	<-gate.ctx.Done()
	close(release)
	<-done
	if cut.Load() {
		t.Fatal("exit cut a maintenance write")
	}
	if gate.write(func(context.Context) error { return nil }) == nil {
		t.Fatal("gate still open after exit")
	}
}

// shortWriter accepts one byte less than it is given and reports no error.
type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return max(0, len(p)-1), nil }

// Whatever the maintenance work does, the process exits once: with the code of the answer when
// the answer went out, and with the fail-closed code, without starting the work, when it did not.
func TestPipelineExitWhateverMaintenanceDoes(t *testing.T) {
	panics := func(*writeGate, chan struct{}) { panic("maintenance") }
	refused := func(g *writeGate, _ chan struct{}) {
		g.close() // the deadline fell between two writes
		if g.write(func(context.Context) error { return nil }) == nil {
			t.Error("a write ran after the gate closed")
		}
	}
	// waits is a lock wait: it ends when closing the gate cancels its context.
	waits := func(g *writeGate, entered chan struct{}) {
		_ = g.write(func(ctx context.Context) error { close(entered); <-ctx.Done(); return ctx.Err() })
	}
	waitsAndPanics := func(g *writeGate, entered chan struct{}) { waits(g, entered); panic("maintenance") }
	for _, tc := range []struct {
		name    string
		after   func(*writeGate, chan struct{})
		stdout  io.Writer
		timeout bool
		ran     bool
		code    int
	}{
		{name: "panic", after: panics, stdout: &bytes.Buffer{}, ran: true},
		{name: "write refused", after: refused, stdout: &bytes.Buffer{}, ran: true},
		{name: "timeout during a wait", after: waits, stdout: &bytes.Buffer{}, timeout: true, ran: true},
		{name: "timeout, then panic", after: waitsAndPanics, stdout: &bytes.Buffer{}, timeout: true, ran: true},
		{name: "short write", after: panics, stdout: shortWriter{}, code: exitFailClosed},
		{name: "short write of a flushed stream", after: panics, stdout: struct {
			shortWriter
			*flushOnly
		}{}, code: exitFailClosed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gate, entered, deadline := newWriteGate(t.Context()), make(chan struct{}), make(chan time.Time)
			var ran atomic.Bool
			exits := make(chan int, 2)
			out := &output{stdout: tc.stdout, stderr: &bytes.Buffer{}, exit: func(c int) { exits <- c }, maintenanceDeadline: deadline}
			done := make(chan struct{})
			go func() {
				defer close(done)
				out.deliver(answer{stdout: "answer", gate: gate, after: func() { ran.Store(true); tc.after(gate, entered) }})
			}()
			if tc.timeout {
				<-entered
				deadline <- time.Time{}
			}
			<-done
			if code := <-exits; code != tc.code || len(exits) != 0 {
				t.Errorf("exit code %d and %d further exits, want %d once", code, len(exits), tc.code)
			}
			if ran.Load() != tc.ran {
				t.Errorf("maintenance ran = %v, want %v", ran.Load(), tc.ran)
			}
			if tc.timeout && gate.write(func(context.Context) error { return nil }) == nil {
				t.Error("the gate is open after the deadline")
			}
		})
	}
}

type flushOnly struct{}

func (*flushOnly) Flush() error { return nil }
