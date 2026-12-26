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
