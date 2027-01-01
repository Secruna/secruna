// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/schema"
)

// TestLockBudget: an append waits for the log's lock until shortly before the hook's deadline, so
// that the hook still answers itself when the wait fails; past that point (the maintenance after a
// late answer) it waits for the default budget.
func TestLockBudget(t *testing.T) {
	t.Parallel()

	for left, want := range map[time.Duration]time.Duration{
		LocalDeadline:            LocalDeadline - lockMargin,
		lockMargin + time.Second: time.Second,
		lockMargin + 1:           1,
		lockMargin:               fslock.DefaultBudget,
		0:                        fslock.DefaultBudget,
		-time.Second:             fslock.DefaultBudget,
	} {
		if got := lockBudget(left); got != want {
			t.Errorf("lockBudget(%v) = %v, want %v", left, got, want)
		}
	}
}

// TestPipelineAppendsUseLockBudget: the decision record and the record of a failure that the client
// never sees both wait for the budget of the pipeline, not for a fixed one.
func TestPipelineAppendsUseLockBudget(t *testing.T) {
	t.Parallel()

	for event, payload := range map[string]string{
		"PreToolUse":  fmt.Sprintf(envOutboundPayload, 1),
		"PostToolUse": "{",
	} {
		t.Run(event, func(t *testing.T) {
			t.Parallel()

			asked := 0
			in := pipelineInputs{
				env: testNowEnv(""), version: "0.0.0-test", now: realNow, newID: eventlog.NewEventID,
				lockBudget: func() time.Duration { asked++; return time.Second },
			}
			runPipeline(t.Context(), Invocation{Client: "claude-code", Event: event, Home: permissiveHome(t)}, strings.NewReader(payload), in)

			if asked == 0 {
				t.Error("no append asked for the budget")
			}
		})
	}
}

// TestPipelineCacheUsesLockBudget: a hook that finds no compiled policy waits for the one that compiles it for the
// budget of the pipeline too. With a fixed budget, hooks that start together on a slow machine lost their records.
func TestPipelineCacheUsesLockBudget(t *testing.T) {
	t.Parallel()

	home := permissiveHome(t)
	dir := filepath.Join(home, "state", "compiled")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	lock, err := fslock.Acquire(t.Context(), filepath.Join(dir, ".lock"), fslock.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Release() }()

	asked := 0
	in := pipelineInputs{
		env: testNowEnv(""), version: "0.0.0-test", now: realNow, newID: eventlog.NewEventID,
		lockBudget: func() time.Duration { asked++; return time.Millisecond },
	}
	out := runPipeline(t.Context(), Invocation{Client: "claude-code", Event: "PreToolUse", Home: home}, strings.NewReader(fmt.Sprintf(envOutboundPayload, 1)), in)

	if out.kind != FailurePolicyInvalid {
		t.Errorf("kind %q, want %q: the lock is held", out.kind, FailurePolicyInvalid)
	}
	if asked == 0 {
		t.Error("the wait for the compiled policy did not ask for the budget")
	}
}

// TestPipelineReplayRecordWaitsForLog: the record that a second delivery replays waits for the log's lock for the
// budget of the pipeline, together with the decision. With a fixed budget it was dropped on a busy log, and the second
// delivery of one call was evaluated and logged again.
func TestPipelineReplayRecordWaitsForLog(t *testing.T) {
	t.Parallel()

	home := permissiveHome(t)
	// Another hook takes the lock as soon as this one has decided, and keeps it until this one asks how long it may
	// wait.
	var other *fslock.Lock
	contended := false
	release := func() {
		if other != nil {
			if err := other.Release(); err != nil {
				t.Error(err)
			}
			other = nil
		}
	}
	in := pipelineInputs{env: testNowEnv(""), version: "0.0.0-test", now: realNow, newID: eventlog.NewEventID}
	in.lockBudget = func() time.Duration {
		if other != nil && len(dedupFiles(t, home)) != 1 {
			t.Error("the record to replay is not staged before the wait for the lock")
		}
		release()
		return LocalDeadline
	}
	in.resolving = func(schema.Decision, Request) {
		if contended {
			return
		}
		lock, err := fslock.Acquire(t.Context(), filepath.Join(home, "events", ".lock"), fslock.Options{Budget: 1})
		if err != nil {
			t.Error(err)
			return
		}
		other, contended = lock, true
	}
	inv, payload := Invocation{Client: "claude-code", Event: "PreToolUse", Home: home}, fmt.Sprintf(envOutboundPayload, 1)
	first := runPipeline(t.Context(), inv, strings.NewReader(payload), in)
	release()
	if !contended {
		t.Fatal("the lock was never contended")
	}
	second := runPipeline(t.Context(), inv, strings.NewReader(payload), in)

	if first.stdout != second.stdout || first.stderr != second.stderr || first.code != second.code {
		t.Errorf("answers differ: (%q, %q, %d), (%q, %q, %d)", first.stdout, first.stderr, first.code, second.stdout, second.stderr, second.code)
	}
	if recs := pipelineRecords(t, home); len(recs) != 1 {
		t.Errorf("%d records for two deliveries, want 1", len(recs))
	}
}

// TestPipelineLaterRecordsUseLockBudget: the record that links Cursor's post-execution event to its decision is written
// after the answer and asks for the budget of the pipeline. The one that keeps a repeated post-execution event out of
// the log is published by the append itself, so nothing waits for the lock again.
func TestPipelineLaterRecordsUseLockBudget(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		client, event, payload string
		later                  int // waits for the lock after the append
	}{
		{"claude-code", "PostToolUse", `{"session_id":"acme","cwd":"/tmp","hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"git status"},"tool_response":{"stdout":""},"tool_use_id":"call-1"}`, 0},
		{"cursor", "preToolUse", `{"conversation_id":"acme","generation_id":"gen-1","cursor_version":"3.21.18","workspace_roots":["/tmp"],"hook_event_name":"preToolUse","tool_name":"Shell","tool_input":{"command":"git status","working_directory":"/tmp"},"tool_use_id":"call-1","cwd":"/tmp"}`, 1},
	} {
		t.Run(tc.client, func(t *testing.T) {
			t.Parallel()

			home, asked := permissiveHome(t), 0
			// Another hook does the maintenance, whose own appends ask for the budget too.
			if err := os.MkdirAll(filepath.Join(home, "state"), 0o700); err != nil {
				t.Fatal(err)
			}
			lock, err := fslock.Acquire(t.Context(), filepath.Join(home, "state", "maintenance.lock"), fslock.Options{})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = lock.Release() }()

			in := pipelineInputs{env: testNowEnv(""), version: "0.0.0-test", now: realNow, newID: eventlog.NewEventID}
			in.lockBudget = func() time.Duration {
				if len(pipelineRecords(t, home)) > 0 {
					asked++
				}
				return time.Second
			}
			out := runPipeline(t.Context(), Invocation{Client: tc.client, Event: tc.event, Home: home}, strings.NewReader(tc.payload), in)
			if out.after != nil {
				out.after()
			}

			if recs := pipelineRecords(t, home); len(recs) != 1 || asked != tc.later {
				t.Errorf("%d records, budget asked %d times after the append; want 1 and %d", len(recs), asked, tc.later)
			}
			if _, err := os.Stat(filepath.Join(home, "state", "dedup", dedupKey(tc.client, "call-1", tc.event, "", ""))); err != nil {
				t.Errorf("the record of the event: %v", err)
			}
		})
	}
}
