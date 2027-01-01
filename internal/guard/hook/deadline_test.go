// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/platform/fslock"
)

// TestWatchdogDeliversLoggedDecision: a deadline that fires while the decision record is appended waits
// for the append, and one that fires after it does not; both answer with the decision, because the log
// says that the call was decided. An append that fails or does not end leaves deadline_exceeded.
func TestWatchdogDeliversLoggedDecision(t *testing.T) {
	t.Parallel()

	decided := answer{stdout: "{\"decided\":true}\n"}
	never := make(chan time.Time)

	for _, tc := range []struct {
		name  string
		end   func(settle func(error), fire func())
		grace <-chan time.Time
		code  int
	}{
		{"during the append", func(settle func(error), fire func()) { fire(); settle(nil) }, never, 0},
		{"right after the append", func(settle func(error), fire func()) { settle(nil); fire() }, never, 0},
		{"append fails", func(settle func(error), fire func()) { fire(); settle(eventlog.ErrNotWritable) }, never, exitFailClosed},
		{"append does not end", func(_ func(error), fire func()) { fire() }, fired(), exitFailClosed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec, out := newRecorder()
			out.failures, out.appendDeadline = &failures{}, tc.grace
			settle := out.failures.computed(decided, "")
			deadline := make(chan time.Time)
			go out.watchdog(deadline)
			tc.end(settle, func() { deadline <- time.Time{} })

			if code := <-rec.exits; code != tc.code {
				t.Fatalf("exit %d, want %d", code, tc.code)
			}
			want := decided.stdout
			if tc.code != 0 {
				want = ""
			}
			if got := rec.stdout.String(); got != want {
				t.Errorf("stdout %q, want %q", got, want)
			}
		})
	}
}

// TestPipelinePublishesDecisionAroundAppend: the pipeline publishes its answer before the append and
// settles it when the record is in the log, for a permission event and for a post-execution event, so
// that a deadline while the later state files are written does not turn a logged call into a failure.
func TestPipelinePublishesDecisionAroundAppend(t *testing.T) {
	t.Parallel()

	for event, payload := range map[string]string{
		"PreToolUse":  fmt.Sprintf(envOutboundPayload, 1),
		"PostToolUse": `{"session_id":"acme","cwd":"/tmp","hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"git status"},"tool_response":{"stdout":""},"tool_use_id":"call-1"}`,
	} {
		t.Run(event, func(t *testing.T) {
			t.Parallel()

			home, known := permissiveHome(t), &failures{}
			var during, after bool
			in := pipelineInputs{env: testNowEnv(""), version: "0.0.0-test", now: realNow, newID: eventlog.NewEventID, failures: known}
			in.lockBudget = func() time.Duration { // asked at the append, then for the record of the duplicate check
				c := known.outcome.Load()
				switch {
				case c == nil:
				case len(pipelineRecords(t, home)) == 0:
					during = true
				default:
					_, logged := known.settled(fired())
					after = logged
				}
				return time.Second
			}
			runPipeline(t.Context(), Invocation{Client: "claude-code", Event: event, Home: home}, strings.NewReader(payload), in)
			// The duplicate record is published in the append's own hold of the lock, so no later wait may
			// ask for the budget: the answer must be settled by the time the pipeline returns.
			if _, logged := known.settled(fired()); logged && len(pipelineRecords(t, home)) > 0 {
				after = true
			}

			if !during || !after {
				t.Errorf("answer published before the append %v, settled after it %v; want both", during, after)
			}
		})
	}
}

// TestPipelineSettlesKeptRecord: while another process holds the lock of the log, the answer is settled as
// soon as the record is saved for the next holder. A deadline during the rest of the wait therefore answers
// with the decision, and not with a failure for a call that the log will show as decided.
func TestPipelineSettlesKeptRecord(t *testing.T) {
	t.Parallel()

	for event, payload := range map[string]string{
		"PreToolUse":  fmt.Sprintf(envOutboundPayload, 1),
		"PostToolUse": `{"session_id":"acme","cwd":"/tmp","hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"git status"},"tool_response":{"stdout":""},"tool_use_id":"call-1"}`,
	} {
		t.Run(event, func(t *testing.T) {
			t.Parallel()

			home, known := permissiveHome(t), &failures{}
			if err := os.MkdirAll(filepath.Join(home, "events"), 0o700); err != nil {
				t.Fatal(err)
			}
			held, err := fslock.Acquire(t.Context(), filepath.Join(home, "events", ".lock"), fslock.Options{})
			if err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			returned := make(chan struct{})
			go func() {
				defer close(returned)
				in := pipelineInputs{env: testNowEnv(""), version: "0.0.0-test", now: realNow, newID: eventlog.NewEventID, failures: known, lockBudget: func() time.Duration { return time.Hour }}
				runPipeline(ctx, Invocation{Client: "claude-code", Event: event, Home: home}, strings.NewReader(payload), in)
			}()

			settled := false
			for end := time.Now().Add(30 * time.Second); !settled && time.Now().Before(end); time.Sleep(time.Millisecond) {
				_, settled = known.settled(fired())
			}
			select {
			case <-returned:
				t.Error("the append ended while the lock was held")
			default:
			}
			if !settled {
				t.Error("the answer is not settled although the record waits in events/pending")
			}

			cancel()
			<-returned
			if err := held.Release(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestWatchdogReportsDeadline: in a benchlock build the watchdog's exit names deadline_exceeded and
// writes the hold line, also when the pipeline never returned; the pipeline adds no second failure line.
func TestWatchdogReportsDeadline(t *testing.T) {
	t.Parallel()

	rec, out := newRecorder()
	out.failures = &failures{}
	entered, release, returned := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(returned)
		withBenchlock(true, &rec.stderr, pipelineInputs{env: testNowEnv(""), now: realNow, failures: out.failures}, func(in pipelineInputs) answer {
			in.opened(fixedHolds{time.Microsecond})
			close(entered)
			<-release
			in.failed(FailureLogNotWritable)
			return answer{}
		})
	}()
	<-entered
	out.watchdog(fired())
	if code := <-rec.exits; code != exitFailClosed {
		t.Fatalf("exit %d, want %d", code, exitFailClosed)
	}
	close(release)
	<-returned

	want := "{\"hook_failure\":\"deadline_exceeded\"}\n{\"lock_hold_ns\":[1000]}\n"
	if got := strings.Replace(rec.stderr.String(), deadlineMessage(), "", 1); got != want {
		t.Errorf("stderr %q, want %q", got, want)
	}
}

// TestWatchdogReportsDeadlineAfterPipeline: the pipeline has written its lines without a failure when the
// deadline fires before its answer: the failure line still follows, without a second hold line.
func TestWatchdogReportsDeadlineAfterPipeline(t *testing.T) {
	t.Parallel()

	var stderr bytes.Buffer
	known := &failures{}
	withBenchlock(true, &stderr, pipelineInputs{env: testNowEnv(""), now: realNow, failures: known}, func(pipelineInputs) answer { return answer{} })
	known.report(FailureDeadlineExceeded)
	known.report(FailureDeadlineExceeded)
	if want := "{\"lock_hold_ns\":[]}\n{\"hook_failure\":\"deadline_exceeded\"}\n"; stderr.String() != want {
		t.Errorf("stderr %q, want %q", stderr.String(), want)
	}
}

type fixedHolds []time.Duration

func (h fixedHolds) Holds() []time.Duration { return h }

// TestHookKeepsRecordPastDeadline: the lock of the log is held until after the hook has ended. The hook
// answers with its decision and names no failure, and the next hook appends the record that waited.
func TestHookKeepsRecordPastDeadline(t *testing.T) {
	bin := pipelineBinary(t, "benchlock,testkeys")
	home := permissiveHome(t)
	free, _, _ := runHookEnv(t, bin, home, 1, nil)

	held, err := fslock.Acquire(t.Context(), filepath.Join(home, "events", ".lock"), fslock.Options{})
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code := runHookEnv(t, bin, home, 2, nil)
	if err := held.Release(); err != nil {
		t.Fatal(err)
	}
	if code != 0 || stdout != free || strings.Contains(stderr, "hook_failure") {
		t.Fatalf("lock held past the deadline: exit %d, stdout %q, stderr %q; want the decision %q", code, stdout, stderr, free)
	}
	if n := len(pipelineRecords(t, home)); n != 1 {
		t.Fatalf("%d records while the lock was held, want 1", n)
	}

	runHookEnv(t, bin, home, 3, nil)
	seen := map[any]int{}
	for _, rec := range pipelineRecords(t, home) {
		seen[rec["tool_use_id"]]++
	}
	for n := 1; n <= 3; n++ {
		if id := fmt.Sprintf("call-env-%d", n); seen[id] != 1 {
			t.Errorf("%d records of %s, want 1", seen[id], id)
		}
	}
	rep, err := eventlog.Verify(context.WithoutCancel(t.Context()), home)
	if err != nil || !rep.Intact() {
		t.Errorf("verify: %v, %v", rep, err)
	}
	if _, err := os.Stat(filepath.Join(home, "events", "pending")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("events/pending after the last append: %v, want it gone", err)
	}
}
