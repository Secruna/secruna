// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/pkg/schema"
)

func expiredPause(t *testing.T, home string) time.Time {
	t.Helper()
	start := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	s := state.PauseStore{Home: home, Now: func() time.Time { return start }, Log: func(context.Context, string, state.Pause, string) error { return nil }}
	if _, err := s.Start(t.Context(), time.Minute, "bootstrap script", state.PauseSettings{AllowPause: true}); err != nil {
		t.Fatal(err)
	}
	return start.Add(time.Minute)
}

// Both readers have read the same expired file before either tries to remove it.
// Only the remover may emit guard.resumed (guard-runtime §12.4 item 5).
func TestPauseExpiryConcurrentReaders(t *testing.T) {
	home := privateDir(t)
	now := expiredPause(t, home)
	read, release := make(chan struct{}, 2), make(chan struct{})
	events, done := make(chan string, 2), make(chan error, 2)
	for range 2 {
		go func() {
			s := state.PauseStore{
				Home: home, Now: func() time.Time { read <- struct{}{}; <-release; return now },
				Log: func(_ context.Context, typ string, _ state.Pause, endedBy string) error {
					events <- typ + "/" + endedBy
					return nil
				},
			}
			_, active, err := s.Active(t.Context())
			if active {
				err = errors.New("expired pause is active")
			}
			done <- err
		}()
	}
	<-read
	<-read
	close(release)
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	close(events)
	var got []string
	for event := range events {
		got = append(got, event)
	}
	if len(got) != 1 || got[0] != "guard.resumed/expiry" {
		t.Fatalf("concurrent expiry did not emit exactly one guard.resumed/expiry: %v", got)
	}
}

func TestPauseExpiryPreservesReplacement(t *testing.T) {
	home := privateDir(t)
	now := expiredPause(t, home)
	read, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	logged := false
	s := state.PauseStore{
		Home: home, Now: func() time.Time { close(read); <-release; return now },
		Log: func(context.Context, string, state.Pause, string) error { logged = true; return nil },
	}
	go func() { _, _, err := s.Active(t.Context()); done <- err }()
	<-read
	replacement, err := json.Marshal(state.Pause{StartedAt: now, Until: now.Add(time.Minute), Reason: "replacement"})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(home, "state", "pause.json")
	if err := os.WriteFile(file, replacement, 0o600); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; !errors.Is(err, state.ErrPauseStore) || logged {
		t.Fatalf("stale expiry: error %v, logged %t", err, logged)
	}
	if got, err := os.ReadFile(file); err != nil || !bytes.Equal(got, replacement) {
		t.Fatalf("replacement pause changed: %q, %v", got, err)
	}
}

// Separate hook processes for different calls share only the on-disk pause and log.
func TestHookConcurrentPauseExpiry(t *testing.T) {
	home, repo := pipelineHome(t), t.TempDir()
	_ = expiredPause(t, home)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var commands []*exec.Cmd
	var inputs []io.WriteCloser
	outputs := make([]bytes.Buffer, 2)
	for i := range 2 {
		cmd := exec.CommandContext(t.Context(), self, "-test.run=^TestConcurrentPauseHookHelper$", "--", "pause-expiry-child", home, fmt.Sprint(i))
		cmd.Stdout, cmd.Stderr = &outputs[i], &outputs[i]
		input, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = input.Close(); _ = cmd.Process.Kill() })
		commands, inputs = append(commands, cmd), append(inputs, input)
	}
	for i, input := range inputs {
		payload := map[string]any{
			"session_id": "acme", "cwd": repo, "hook_event_name": "PreToolUse", "permission_mode": "default",
			"tool_name": "Bash", "tool_input": map[string]any{"command": "ls"}, "tool_use_id": fmt.Sprintf("call-%d", i),
		}
		if err := json.NewEncoder(input).Encode(payload); err != nil {
			t.Fatal(err)
		}
		if err := input.Close(); err != nil {
			t.Fatal(err)
		}
	}
	for i, cmd := range commands {
		if err := cmd.Wait(); err != nil {
			t.Fatalf("hook process: %v: %s", err, outputs[i].String())
		}
	}
	if _, err := os.Stat(filepath.Join(home, "state", "pause.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired pause remains: %v", err)
	}
	records := pipelineRecords(t, home)
	resumed := recordsOfType(records, "guard.resumed")
	if len(resumed) != 1 || resumed[0]["lifecycle"].(map[string]any)["ended_by"] != "expiry" {
		t.Fatalf("expected one expiry record, got %v", resumed)
	}
	if got := len(recordsOfType(records, "guard.decision")); got != 2 {
		t.Fatalf("only %d of two distinct hook calls made a decision", got)
	}
	for _, record := range records {
		raw, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.Validate(schema.EventV1, raw); err != nil {
			t.Fatal(err)
		}
	}
}

func TestConcurrentPauseHookHelper(t *testing.T) {
	args := os.Args
	if len(args) < 4 || args[len(args)-3] != "pause-expiry-child" {
		return
	}
	home, index := args[len(args)-2], args[len(args)-1]
	ids := 0
	in := pipelineInputs{
		env: func(string) string { return "" }, version: "0.0.0-test",
		now:   func() time.Time { return time.Date(2026, 11, 20, 9, 1, 0, 0, time.UTC) },
		newID: func() string { ids++; return fmt.Sprintf("evt_%s%025d", index, ids) },
		// The two hooks start together on a cold cache, and one waits for the other's compile; the default lock
		// budget of a hook is no part of this test and runs out on a loaded machine.
		lockBudget: func() time.Duration { return 30 * time.Second },
	}
	got := runPipeline(t.Context(), Invocation{Client: "claude-code", Event: "PreToolUse", Home: home}, os.Stdin, in)
	if got.kind != "" || got.code != 0 {
		t.Fatalf("hook failed: %+v", got)
	}
}
