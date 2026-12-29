// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// output is the one way out of the hook process: the output mutex that the main
// goroutine and the watchdog share (guard-runtime §9.1). Whichever takes it
// first writes the whole answer and exits; the other writes nothing.
type output struct {
	mu                  sync.Mutex
	answered            bool
	stdout              io.Writer
	stderr              io.Writer
	exit                func(code int)
	exited              atomic.Bool         // set by the one call of exit
	maintenanceDeadline <-chan time.Time    // injected by tests; production uses a six millisecond timer
	appendDeadline      <-chan time.Time    // injected by tests; production uses appendGrace
	recordDeadline      <-chan time.Time    // injected by tests; production uses failureRecordBudget
	graceDeadline       <-chan time.Time    // injected by tests; production uses maintenanceGrace
	failures            *failures           // what the failure rule may trust; nil fails closed
	flushed             atomic.Pointer[int] // the exit code of the answer, once its bytes were flushed
}

// maintenanceGrace is what the watchdog leaves to background work that is still running at the
// process deadline: more than the lock hold and the fsync of one append (§8.5).
const maintenanceGrace = 50 * time.Millisecond

// appendGrace is what the watchdog leaves to an append of the call's record that is in progress at the
// deadline: more than one append takes once it has the lock (§8.5).
const appendGrace = 250 * time.Millisecond

// reportBound ends the diagnostics of a benchlock build when nobody drains standard error.
const reportBound = time.Second

// deliver writes the answer and exits with its code, unless an answer was
// delivered before. It reports whether this call was the one that answered. The
// mutex stays held through exit, so that nothing can be written after the
// answer. An answer that cannot be written whole exits with the fail-closed code:
// the client must not read a missing or cut answer as "no objection".
func (o *output) deliver(a answer) bool {
	o.mu.Lock()
	defer o.mu.Unlock()

	return o.deliverLocked(a)
}

// deliverLocked is deliver with the output mutex already held.
func (o *output) deliverLocked(a answer) bool {
	if o.answered {
		return false
	}

	o.answered = true
	var (
		record     func(context.Context)
		recordGate *writeGate
	)
	if a.kind != "" {
		if a.kind == FailureDeadlineExceeded {
			record, recordGate = o.failures.deadlineRecord(a.kind)
		}
		a = o.failures.render(a.kind)
	}
	code := a.code

	if !send(o.stdout, a.stdout) {
		// Standard output may hold a part of the answer: only the fail-closed message
		// may follow it, not a note that belongs to the answer.
		code, a.stderr = exitFailClosed, failClosedText+"\n"
	}
	if !send(o.stderr, a.stderr) {
		code = exitFailClosed
	}
	flushed := code
	o.flushed.Store(&flushed)
	a.timings.mark(11)
	if code != exitFailClosed && record != nil {
		deadline := o.recordDeadline
		if deadline == nil {
			timer := time.NewTimer(failureRecordBudget)
			defer timer.Stop()
			deadline = timer.C
		}
		recordWithin(record, recordGate, deadline)
	}
	if code != exitFailClosed && a.after != nil {
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer func() { _ = recover() }()
			a.after()
		}()
		deadline := o.maintenanceDeadline
		if deadline == nil {
			timer := time.NewTimer(6 * time.Millisecond)
			defer timer.Stop()
			deadline = timer.C
		}
		select {
		case <-done:
		case <-deadline:
			if a.gate != nil {
				a.gate.close()
			}
		}
	}
	if a.timings != nil {
		a.timings.mark(12)
		if _, err := io.WriteString(o.stderr, a.timings.line()); err != nil {
			code = exitFailClosed
		}
	}
	o.exitOnce(code)

	return true
}

// send writes the whole text to the stream and flushes it. It reports whether all
// of it went out.
func send(w io.Writer, text string) bool {
	if !writeWhole(w, text) {
		return false
	}
	if f, ok := w.(interface{ Flush() error }); ok {
		return f.Flush() == nil
	}

	return true
}

// writeWhole continues after a short write, with or without an error, for as long
// as the stream takes bytes. Bytes that are out cannot be taken back, so completing
// the text is the only way not to leave a part of it (SEC-22). A stream that takes
// nothing more, or miscounts, ends the attempt; the watchdog bounds one that blocks.
func writeWhole(w io.Writer, text string) bool {
	for text != "" {
		n, err := io.WriteString(w, text)
		if n <= 0 || n > len(text) || (n == len(text) && err != nil) {
			return false
		}
		text = text[n:]
	}

	return true
}

// recordWithin starts record after flushing the answer, then waits until completion or
// deadline. Clients that wait for exit or stdout EOF still wait for this work. At the
// deadline, closing the gate cancels lock waits and refuses later writes, but waits for
// an append already in progress. That wait has no hard bound if the filesystem stalls.
func recordWithin(record func(context.Context), gate *writeGate, deadline <-chan time.Time) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = recover() }()
		_ = gate.write(func(ctx context.Context) error { record(ctx); return nil })
	}()
	select {
	case <-done:
	case <-deadline:
		gate.close()
	}
}

// writeGate lets background work write only until the process decides to exit.
// close cancels the work's context (a lock wait ends at its next back-off step),
// waits for a write in progress and refuses later ones, so that exit never cuts
// a log append, a prune or a state write in half.
type writeGate struct {
	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	closed bool
}

func newWriteGate(parent context.Context) *writeGate {
	ctx, cancel := context.WithCancel(parent)
	return &writeGate{ctx: ctx, cancel: cancel}
}

func (g *writeGate) write(f func(context.Context) error) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return context.Canceled
	}
	return f(g.ctx)
}

func (g *writeGate) close() {
	g.cancel()
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
}

// exitOnce ends the process with code unless the process is already ending.
func (o *output) exitOnce(code int) {
	if o.exited.CompareAndSwap(false, true) {
		o.exit(code)
	}
}

// watchdog enforces the hook's own deadline (SEC-22): when the deadline fires
// before the main goroutine has answered, it answers with failure kind
// deadline_exceeded, unless the record of the call's decision is in the log: then
// the answer is that decision, because the log must not say otherwise. An append in
// progress gets appendGrace to end. The watchdog runs in its own goroutine. When the main goroutine
// holds the output mutex at the deadline, its answer is still being written
// (a client that does not drain the pipe blocks the write): the watchdog then
// ends the process with the fail-closed code without writing, because exit
// code 2 blocks on every client and needs no well-formed output (§4 rule 3).
// When that answer is already flushed, only background work is left: it gets a
// short grace to end the write it is in, and the process ends with the code of
// the answer. A write that stalls longer is cut; the event log repairs a torn
// line and a chain head that is behind on the next append (§8.6).
func (o *output) watchdog(deadline <-chan time.Time) {
	<-deadline

	if !o.mu.TryLock() {
		code := o.flushed.Load()
		if code == nil {
			o.report(FailureDeadlineExceeded)
			o.exitOnce(exitFailClosed)

			return
		}
		grace := o.graceDeadline
		if grace == nil {
			timer := time.NewTimer(maintenanceGrace)
			defer timer.Stop()
			grace = timer.C
		}
		<-grace // the main goroutine ends the process itself when its work ends first
		o.exitOnce(*code)

		return
	}
	defer o.mu.Unlock()

	grace := o.appendDeadline
	if grace == nil {
		timer := time.NewTimer(appendGrace)
		defer timer.Stop()
		grace = timer.C
	}
	a, logged := o.failures.settled(grace)
	if !logged {
		a = failure(FailureDeadlineExceeded)
	}
	o.report(a.kind)
	o.deliverLocked(a)
}

// report writes the diagnostics of a benchlock build before the process ends; no other build has any.
func (o *output) report(kind FailureKind) {
	if o.failures == nil || o.failures.reporter.Load() == nil {
		return
	}
	done := make(chan struct{})
	go func() { defer close(done); o.failures.report(kind) }()
	bound := time.NewTimer(reportBound)
	defer bound.Stop()
	select {
	case <-done:
	case <-bound.C:
	}
}
