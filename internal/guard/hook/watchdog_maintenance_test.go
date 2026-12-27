// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

// The process deadline can fall into the maintenance that follows a flushed answer. The watchdog
// then lets a write in progress end and keeps the exit code of the answer; a write that stalls
// ends with the grace period, with that same code: the client already has the whole answer.
func TestWatchdogDuringMaintenance(t *testing.T) {
	for _, stalled := range []bool{false, true} {
		t.Run(fmt.Sprintf("stalled=%t", stalled), func(t *testing.T) {
			gate := newWriteGate(t.Context())
			grace := make(chan time.Time)
			entered, release := make(chan struct{}), make(chan struct{})
			delivered, watched := make(chan struct{}), make(chan struct{})
			var finished, cut atomic.Bool
			exits := make(chan int, 2)
			out := &output{
				stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, maintenanceDeadline: make(chan time.Time), graceDeadline: grace,
				exit: func(c int) { cut.Store(!finished.Load()); exits <- c },
			}
			go func() {
				defer close(delivered)
				out.deliver(answer{stdout: "answer", gate: gate, after: func() {
					_ = gate.write(func(context.Context) error {
						close(entered)
						<-release
						finished.Store(true)
						return nil
					})
				}})
			}()
			<-entered
			go func() { defer close(watched); out.watchdog(fired()) }()
			if stalled {
				select {
				case grace <- time.Time{}:
				case <-watched: // it did not wait
				}
				<-watched
				close(release)
				<-delivered
			} else {
				select {
				case <-watched: // it did not wait
				case <-time.After(20 * time.Millisecond):
				}
				close(release)
				<-delivered
				close(grace)
				<-watched
			}
			if code := <-exits; code != 0 || len(exits) != 0 {
				t.Errorf("exit code %d and %d further exits, want 0 once", code, len(exits))
			}
			if cut.Load() != stalled {
				t.Errorf("write cut = %t, want %t", cut.Load(), stalled)
			}
		})
	}
}
