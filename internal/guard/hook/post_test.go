// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/schema"

	"github.com/google/go-cmp/cmp"
)

func maintenanceFixture(t *testing.T) (string, *eventlog.Log, func() event.Envelope, *time.Time) {
	t.Helper()
	home := t.TempDir()
	stamp := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	seq := 0
	newID := func() string { seq++; return fmt.Sprintf("evt_%026d", seq) }
	envelope := func() event.Envelope { return event.Envelope{ID: newID(), TS: stamp, Version: "0.0.0-test"} }
	log, err := eventlog.Open(eventlog.Config{Home: home, ChainID: chainID(home), Version: "0.0.0-test", Now: func() time.Time { return stamp }, NewID: newID})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := event.NewError(envelope(), schema.EventError{Code: "test.seed"})
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Append(t.Context(), rec); err != nil {
		t.Fatal(err)
	}
	stamp = stamp.AddDate(0, 0, 40)
	manifest := map[string]any{"installs": []any{map[string]any{"client": "claude-code", "files": []any{map[string]any{"path": filepath.Join(home, "missing.json")}}}}}
	if err := writeState(t.Context(), filepath.Join(home, "state", "applied.json"), manifest); err != nil {
		t.Fatal(err)
	}
	return home, log, envelope, &stamp
}

func TestMaintenanceCorruptState(t *testing.T) {
	for _, kind := range []string{"invalid-json", "partial-decode", "oversized", "directory"} {
		for _, force := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/force=%t", kind, force), func(t *testing.T) {
				home, log, envelope, stamp := maintenanceFixture(t)
				path := filepath.Join(home, "state", "tamper.json")
				raw := "{"
				switch kind {
				case "partial-decode":
					// No successfully decoded field may suppress checking or pruning after an error.
					raw = fmt.Sprintf(`{"last_check_at":%q,"retention_day":%q,"last_digest":false}`, stamp.Add(time.Hour).Format(time.RFC3339), stamp.Format("2006-01-02"))
				case "oversized":
					raw = strings.Repeat("x", (1<<20)+1)
				case "directory":
					if err := os.Mkdir(path, 0o700); err != nil {
						t.Fatal(err)
					}
				}
				if kind != "directory" {
					if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				maintenance(newWriteGate(t.Context()), home, log, envelope, func() time.Time { return *stamp }, force)
				recs := pipelineRecords(t, home)
				for _, rec := range recs {
					raw, err := json.Marshal(rec)
					if err != nil {
						t.Fatal(err)
					}
					for _, problem := range recordProblems([][]byte{raw}) {
						t.Error(problem)
					}
				}
				if diff := cmp.Diff([]string{"unreadable", "removed"}, tamperStates(recs)); diff != "" {
					t.Errorf("state error and manifest check (-want +got): %s", diff)
				}
				tampers := recordsOfType(recs, "guard.tamper.detected")
				if len(tampers) == 1 {
					finding := tampers[0]["tamper"].(map[string]any)["findings"].([]any)[0].(map[string]any)
					if finding["path"] != "state/tamper.json" || finding["client"] != "secruna" {
						t.Error("state finding did not identify tamper.json")
					}
				}
				if _, err := os.Stat(filepath.Join(home, "events", "2026-01-01.jsonl")); !os.IsNotExist(err) {
					t.Errorf("retention did not remove the expired log: %v", err)
				}
				if kind != "directory" {
					var state struct {
						LastCheck time.Time `json:"last_check_at"`
						Day       string    `json:"retention_day"`
					}
					if present, err := readState(t.Context(), path, &state); err != nil || !present || !state.LastCheck.Equal(*stamp) || state.Day != stamp.Format("2006-01-02") {
						t.Errorf("schedule was not repaired: present=%t err=%v state=%+v", present, err, state)
					}
				}
			})
		}
	}
}

func TestMaintenanceSchedule(t *testing.T) {
	home, log, envelope, stamp := maintenanceFixture(t)
	now := func() time.Time { return *stamp }
	maintenance(newWriteGate(t.Context()), home, log, envelope, now, false)
	// An expired file created after this day's prune is kept until the next UTC day.
	old := filepath.Join(home, "events", "2026-01-02.jsonl")
	if err := os.WriteFile(old, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "state", "applied.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	*stamp = stamp.Add(9 * time.Minute)
	maintenance(newWriteGate(t.Context()), home, log, envelope, now, false)
	if diff := cmp.Diff([]string{"removed"}, tamperStates(pipelineRecords(t, home))); diff != "" {
		t.Fatal(diff)
	}
	*stamp = stamp.Add(time.Minute)
	maintenance(newWriteGate(t.Context()), home, log, envelope, now, false)
	if diff := cmp.Diff([]string{"removed", "unreadable"}, tamperStates(pipelineRecords(t, home))); diff != "" {
		t.Fatal(diff)
	}
	if _, err := os.Stat(old); err != nil {
		t.Fatalf("pruned twice on the same UTC day: %v", err)
	}
	*stamp = stamp.AddDate(0, 0, 1)
	maintenance(newWriteGate(t.Context()), home, log, envelope, now, false)
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatalf("next-day retention: %v", err)
	}
}

// A finding keeps its path and loses only the credential-shaped part of it.
func TestMaintenanceFindingPathRedacted(t *testing.T) {
	home, log, envelope, stamp := maintenanceFixture(t)
	marker := syntheticSecrets()["github_token:1"]
	// Short absent paths: a long random temporary directory is itself redacted as high-entropy text.
	base := filepath.Join(string(filepath.Separator), "absent", "acme")
	plain, secret := filepath.Join(base, "settings.json"), filepath.Join(base, marker, "settings.json")
	manifest := map[string]any{"installs": []any{map[string]any{"client": "claude-code", "files": []any{map[string]any{"path": plain}, map[string]any{"path": secret}}}}}
	if err := writeState(t.Context(), filepath.Join(home, "state", "applied.json"), manifest); err != nil {
		t.Fatal(err)
	}
	maintenance(newWriteGate(t.Context()), home, log, envelope, func() time.Time { return *stamp }, true)
	tampers := recordsOfType(pipelineRecords(t, home), "guard.tamper.detected")
	if len(tampers) != 1 {
		t.Fatalf("tamper records=%d", len(tampers))
	}
	var paths []string
	for _, f := range tampers[0]["tamper"].(map[string]any)["findings"].([]any) {
		paths = append(paths, f.(map[string]any)["path"].(string))
	}
	if len(paths) != 2 || paths[0] != plain {
		t.Fatalf("plain path not kept: %q", paths)
	}
	if strings.Contains(paths[1], marker) || !strings.Contains(paths[1], "[REDACTED:") || !strings.HasSuffix(paths[1], ".json") {
		t.Fatalf("credential in path not redacted alone: %q", paths[1])
	}
}

// Exit must not cut a maintenance write: closing the gate waits for the write in
// progress and refuses every later one.
func TestMaintenanceWriteNotCut(t *testing.T) {
	gate := newWriteGate(t.Context())
	entered, release, closed := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var finished, early atomic.Bool
	go func() {
		_ = gate.write(func(context.Context) error {
			close(entered)
			<-release
			finished.Store(true)
			return nil
		})
	}()
	<-entered
	go func() { gate.close(); early.Store(!finished.Load()); close(closed) }()
	<-gate.ctx.Done() // close has begun: it cancels before it waits
	close(release)
	<-closed
	if early.Load() {
		t.Fatal("close returned while a write was in progress")
	}
	ran := false
	if err := gate.write(func(context.Context) error { ran = true; return nil }); err == nil || ran {
		t.Fatal("write after close ran")
	}
}

func TestMaintenanceLockUnavailable(t *testing.T) {
	for _, held := range []bool{false, true} {
		t.Run(fmt.Sprintf("held=%t", held), func(t *testing.T) {
			home, log, envelope, stamp := maintenanceFixture(t)
			path := filepath.Join(home, "state", "maintenance.lock")
			if held {
				lock, err := fslock.Acquire(t.Context(), path, fslock.Options{})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := lock.Release(); err != nil {
						t.Error(err)
					}
				})
			} else if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			maintenance(newWriteGate(t.Context()), home, log, envelope, func() time.Time { return *stamp }, true)
			errs := recordsOfType(pipelineRecords(t, home), "guard.error")
			// A lock held by another hook is skipped silently: that holder does the work, and parallel
			// hooks that fall due together must not add one record each. A lock that cannot be taken
			// for another reason stays visible.
			if held && len(errs) != 1 {
				t.Errorf("a contended maintenance lock added records: %v", errs)
			}
			if !held && (len(errs) != 2 || errs[1]["error"].(map[string]any)["code"] != "maintenance.lock_unavailable") {
				t.Errorf("lock refusal went unreported: %v", errs)
			}
			if _, err := os.Stat(filepath.Join(home, "state", "tamper.json")); !os.IsNotExist(err) {
				t.Errorf("maintenance advanced its schedule without the lock: %v", err)
			}
		})
	}
}
