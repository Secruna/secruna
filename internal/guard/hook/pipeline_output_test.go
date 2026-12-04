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
