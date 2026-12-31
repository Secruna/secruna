// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"

	"github.com/google/go-cmp/cmp"
)

func maintenanceFixture(t *testing.T) (string, *eventlog.Log, func() event.Envelope, *time.Time) {
	t.Helper()
	home := privateDir(t)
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
	manifest := map[string]any{"schema": "secruna.applied/v1", "installs": []any{map[string]any{"client": "claude-code", "files": []any{map[string]any{"path": filepath.Join(home, "missing.json")}}}}}
	if err := writeState(t.Context(), filepath.Join(home, "state", "applied.json"), manifest); err != nil {
		t.Fatal(err)
	}
	return home, log, envelope, &stamp
}

// corruptMaintenanceFile writes one unreadable form of a state file.
func corruptMaintenanceFile(t *testing.T, path, kind string, stamp time.Time) {
	t.Helper()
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
		return
	}
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestMaintenanceCorruptState(t *testing.T) {
	for _, name := range []string{"tamper.json", "hook-maintenance.json"} {
		for _, kind := range []string{"invalid-json", "partial-decode", "oversized", "directory"} {
			for _, force := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/force=%t", name, kind, force), func(t *testing.T) {
					home, log, envelope, stamp := maintenanceFixture(t)
					corruptMaintenanceFile(t, filepath.Join(home, "state", name), kind, *stamp)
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
						if finding["path"] != "state/"+name || finding["client"] != "secruna" {
							t.Errorf("state finding did not identify %s: %v", name, finding)
						}
					}
					if _, err := os.Stat(filepath.Join(home, "events", "2026-01-01.jsonl")); !os.IsNotExist(err) {
						t.Errorf("retention did not remove the expired log: %v", err)
					}
					if name == "hook-maintenance.json" && kind == "directory" {
						return
					}
					var state struct {
						LastCheck time.Time `json:"last_check_at"`
						Day       string    `json:"retention_day"`
					}
					if present, err := readState(t.Context(), filepath.Join(home, "state", "hook-maintenance.json"), &state); err != nil || !present || !state.LastCheck.Equal(*stamp) || state.Day != stamp.Format("2006-01-02") {
						t.Errorf("schedule was not saved: present=%t err=%v state=%+v", present, err, state)
					}
				})
			}
		}
	}
}

// watchedFile makes path the only file of the manifest, as apply wrote it, and returns its hash.
func watchedFile(t *testing.T, home, path, text string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	hash := policy.Digest([]byte(text))
	manifest := map[string]any{"schema": "secruna.applied/v1", "installs": []any{map[string]any{"client": "claude-code", "files": []any{map[string]any{
		"path": path, "written_size": info.Size(), "written_mtime_ns": info.ModTime().UnixNano(), "written_sha256": hash,
	}}}}}
	if err := writeState(t.Context(), filepath.Join(home, "state", "applied.json"), manifest); err != nil {
		t.Fatal(err)
	}
	return hash
}

// An edit that guard status or sync accepted is no finding of the hook while the accepted state
// holds, and the hook leaves the memory of those checks as they saved it.
func TestMaintenanceAcceptedEdit(t *testing.T) {
	home, log, envelope, stamp := maintenanceFixture(t)
	now := func() time.Time { return *stamp }
	path := filepath.Join(home, "settings.json")
	base := watchedFile(t, home, path, `{"hooks":{}}`)
	edit := func(text string) os.FileInfo {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info
	}
	const edited = `{"hooks":{},"theme":"dark"}`
	info := edit(edited)
	accepted := state.AcceptedChange{Path: path, BaseSHA256: base, SHA256: policy.Digest([]byte(edited)), Size: info.Size(), MtimeNS: info.ModTime().UnixNano()}
	save := func(c state.AcceptedChange) []byte {
		t.Helper()
		if err := state.SaveTamper(t.Context(), home, state.TamperState{LastCheckAt: *stamp, Accepted: []state.AcceptedChange{c}}); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(home, "state", "tamper.json"))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	saved := save(accepted)
	maintenance(newWriteGate(t.Context()), home, log, envelope, now, true)
	if got := tamperStates(pipelineRecords(t, home)); len(got) != 0 {
		t.Fatalf("an accepted edit was reported: %v", got)
	}
	left, err := os.ReadFile(filepath.Join(home, "state", "tamper.json"))
	if err != nil || !bytes.Equal(left, saved) {
		t.Fatalf("the hook changed tamper.json: err=%v\n%s", err, left)
	}
	// Accepted against another written hash: the manifest has moved on, so it accepts nothing.
	other := accepted
	other.BaseSHA256 = policy.Digest([]byte("other"))
	save(other)
	maintenance(newWriteGate(t.Context()), home, log, envelope, now, true)
	if diff := cmp.Diff([]string{"modified"}, tamperStates(pipelineRecords(t, home))); diff != "" {
		t.Fatalf("accepted against another base: %s", diff)
	}
	// Another edit after the accepted one.
	save(accepted)
	maintenance(newWriteGate(t.Context()), home, log, envelope, now, true)
	edit(`{"hooks":{},"theme":"light!"}`)
	maintenance(newWriteGate(t.Context()), home, log, envelope, now, true)
	if diff := cmp.Diff([]string{"modified", "modified"}, tamperStates(pipelineRecords(t, home))); diff != "" {
		t.Fatalf("edit after the accepted one: %s", diff)
	}
}

// An unchanged finding is recorded again after a day, not at every check.
func TestMaintenanceRepeatsDaily(t *testing.T) {
	home, log, envelope, stamp := maintenanceFixture(t)
	now := func() time.Time { return *stamp }
	start := *stamp
	for _, step := range []struct {
		after time.Duration
		want  int
	}{{0, 1}, {10 * time.Minute, 1}, {24*time.Hour - time.Second, 1}, {24*time.Hour + 10*time.Minute, 2}, {25 * time.Hour, 2}, {49 * time.Hour, 3}} {
		*stamp = start.Add(step.after)
		maintenance(newWriteGate(t.Context()), home, log, envelope, now, false)
		if got := len(tamperStates(pipelineRecords(t, home))); got != step.want {
			t.Fatalf("after %s: %d records, want %d", step.after, got, step.want)
		}
	}
}

// A clock that was set back does not suspend the check until it catches up.
func TestMaintenanceClockSetBack(t *testing.T) {
	home, log, envelope, stamp := maintenanceFixture(t)
	now := func() time.Time { return *stamp }
	maintenance(newWriteGate(t.Context()), home, log, envelope, now, false)
	if err := os.WriteFile(filepath.Join(home, "state", "applied.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	*stamp = stamp.Add(-time.Hour)
	maintenance(newWriteGate(t.Context()), home, log, envelope, now, false)
	if diff := cmp.Diff([]string{"removed", "unreadable"}, tamperStates(pipelineRecords(t, home))); diff != "" {
		t.Fatal(diff)
	}
}

// A call between two checks writes nothing.
func TestMaintenanceIdleWritesNothing(t *testing.T) {
	home, log, envelope, stamp := maintenanceFixture(t)
	now := func() time.Time { return *stamp }
	maintenance(newWriteGate(t.Context()), home, log, envelope, now, false)
	path := filepath.Join(home, "state", "hook-maintenance.json")
	old := stamp.Add(-time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	*stamp = stamp.Add(time.Minute)
	maintenance(newWriteGate(t.Context()), home, log, envelope, now, false)
	info, err := os.Stat(path)
	if err != nil || !info.ModTime().Equal(old) {
		t.Fatalf("the schedule was written again: %v", err)
	}
}

// Every file of the manifest is checked, whatever their number, and the findings are in one order.
func TestTamperFindingsWholeManifest(t *testing.T) {
	home := t.TempDir()
	write := func(client string, reverse bool) {
		t.Helper()
		files := make([]any, 0, 101)
		for i := range 100 {
			files = append(files, map[string]any{"path": filepath.Join(home, fmt.Sprintf("absent-%03d.json", i))})
		}
		files = append(files, files[0]) // two installs may name one file
		if reverse {
			slices.Reverse(files)
		}
		manifest := map[string]any{"schema": "secruna.applied/v1", "installs": []any{map[string]any{"client": client, "files": files}}}
		if err := writeState(t.Context(), filepath.Join(home, "state", "applied.json"), manifest); err != nil {
			t.Fatal(err)
		}
	}
	write("codex", false)
	got := tamperFindings(t.Context(), home, nil)
	if len(got) != 100 || slices.ContainsFunc(got, func(f schema.TamperFinding) bool { return f.State != "removed" }) {
		t.Fatalf("%d findings, want 100 removed files", len(got))
	}
	write("codex", true)
	if diff := cmp.Diff(got, tamperFindings(t.Context(), home, nil)); diff != "" {
		t.Fatalf("the order of the manifest changed the findings: %s", diff)
	}
	// A client that the event schema does not know would make the whole record unwritable.
	write("acme-client", false)
	for _, f := range tamperFindings(t.Context(), home, nil) {
		if f.Client != "secruna" {
			t.Fatalf("finding names client %q", f.Client)
		}
	}
}

// A manifest that is not one of apply says nothing about the files: it is unreadable, not clean.
func TestTamperFindingsForeignManifest(t *testing.T) {
	want := []schema.TamperFinding{{Client: "secruna", Path: "state/applied.json", State: "unreadable"}}
	for _, raw := range []string{`{}`, `null`, `{"installs":[]}`, `{"schema":"secruna.applied/v9","installs":[]}`} {
		home := t.TempDir()
		if err := os.Mkdir(filepath.Join(home, "state"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, "state", "applied.json"), []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(want, tamperFindings(t.Context(), home, nil)); diff != "" {
			t.Errorf("%s: %s", raw, diff)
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
	plain, secret := filepath.Join(base, "config.json"), filepath.Join(base, marker, "settings.json")
	manifest := map[string]any{"schema": "secruna.applied/v1", "installs": []any{map[string]any{"client": "claude-code", "files": []any{map[string]any{"path": plain}, map[string]any{"path": secret}}}}}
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

// cutContext ends when cut says so, which places the end of the maintenance budget exactly.
type cutContext struct {
	context.Context
	cut func() bool
}

func (c cutContext) Err() error {
	if c.cut() {
		return context.Canceled
	}
	return nil
}

func cutGate(t *testing.T, cut func() bool) *writeGate {
	t.Helper()
	gate := newWriteGate(t.Context())
	gate.ctx = cutContext{Context: t.Context(), cut: cut}
	return gate
}

// A check that needs more than one hook's budget to hash the changed files goes on where the
// previous hook stopped; from the start each time, it would never report anything.
func TestMaintenanceResumesCutCheck(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		t.Run(fmt.Sprintf("corrupt=%t", corrupt), func(t *testing.T) {
			home, log, envelope, stamp := maintenanceFixture(t)
			dir := t.TempDir()
			var files []any
			for i := range 40 {
				path := filepath.Join(dir, fmt.Sprintf("changed-%02d.json", i))
				if err := os.WriteFile(path, make([]byte, 300<<10), 0o600); err != nil {
					t.Fatal(err)
				}
				files = append(files, map[string]any{"path": path, "written_sha256": "sha256:other"})
			}
			manifest := map[string]any{"schema": "secruna.applied/v1", "installs": []any{map[string]any{"client": "claude-code", "files": files}}}
			if err := writeState(t.Context(), filepath.Join(home, "state", "applied.json"), manifest); err != nil {
				t.Fatal(err)
			}
			want := 40
			if corrupt {
				corruptMaintenanceFile(t, filepath.Join(home, "state", maintenanceFile), "", *stamp)
				want++ // the schedule itself, found by the first of the hooks
			}
			hooks := 0
			for ; hooks < 20 && len(tamperStates(pipelineRecords(t, home))) == 0; hooks++ {
				asked := 0
				maintenance(cutGate(t, func() bool { asked++; return asked > 20 }), home, log, envelope, func() time.Time { return *stamp }, false)
			}
			if got := len(tamperStates(pipelineRecords(t, home))); got != want || hooks < 2 {
				t.Fatalf("%d findings after %d hooks, want %d after more than one", got, hooks, want)
			}
			maintenance(newWriteGate(t.Context()), home, log, envelope, func() time.Time { return *stamp }, false)
			if got := len(tamperStates(pipelineRecords(t, home))); got != want {
				t.Fatalf("the finished check ran again: %d findings", got)
			}
			// A file that changes again is hashed again, although an earlier check knew it.
			path := filepath.Join(dir, "changed-00.json")
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if got := tamperStates(recheck(t, home, log, envelope, stamp)); len(got) != want+40 || !slices.Contains(got, "removed") {
				t.Fatalf("second check: %v", got)
			}
		})
	}
}

// recheck runs the check when it is due again and returns every record.
func recheck(t *testing.T, home string, log *eventlog.Log, envelope func() event.Envelope, stamp *time.Time) []map[string]any {
	t.Helper()
	*stamp = stamp.Add(10 * time.Minute)
	maintenance(newWriteGate(t.Context()), home, log, envelope, func() time.Time { return *stamp }, false)
	return pipelineRecords(t, home)
}

// A saved result that does not belong to the manifest is ignored: the file is hashed again.
func TestMaintenanceIgnoresInvalidSavedResult(t *testing.T) {
	home, log, envelope, stamp := maintenanceFixture(t)
	path := filepath.Join(t.TempDir(), "settings.json")
	watchedFile(t, home, path, "{}")
	if err := os.WriteFile(path, []byte("{} "), 0o600); err != nil {
		t.Fatal(err)
	}
	recheck(t, home, log, envelope, stamp)
	file := filepath.Join(home, "state", maintenanceFile)
	var saved maintenanceState
	if _, err := readState(t.Context(), file, &saved); err != nil || len(saved.Checked) != 1 {
		t.Fatalf("saved results: %+v, %v", saved.Checked, err)
	}
	saved.Checked[0].BaseSHA256 = "acme"
	if err := writeState(t.Context(), file, saved); err != nil {
		t.Fatal(err)
	}
	*stamp = stamp.AddDate(0, 0, 1)
	if diff := cmp.Diff([]string{"modified", "modified"}, tamperStates(recheck(t, home, log, envelope, stamp))); diff != "" {
		t.Fatal(diff)
	}
}

// The end of the budget right after the record is written does not lose the note that it was
// written, which would add the same record at every hook.
func TestMaintenanceCutAfterRecord(t *testing.T) {
	home, log, envelope, stamp := maintenanceFixture(t)
	for range 3 {
		before := len(pipelineRecords(t, home))
		gate := cutGate(t, func() bool { return len(pipelineRecords(t, home)) > before })
		maintenance(gate, home, log, envelope, func() time.Time { return *stamp }, true)
	}
	if got := recordsOfType(pipelineRecords(t, home), "guard.tamper.detected"); len(got) != 1 {
		t.Fatalf("%d records of one finding", len(got))
	}
}

// The wall-time cap of maintenance can end before the lock is tried. That is not a refused lock: the
// hook adds no record, in the log or waiting in events/pending, where the next hook would append it.
func TestMaintenanceCutBeforeLock(t *testing.T) {
	home, log, envelope, stamp := maintenanceFixture(t)
	before := len(pipelineRecords(t, home))
	gate := newWriteGate(t.Context())
	gate.cancel() // close has begun: it cancels first and refuses writes after that
	maintenance(gate, home, log, envelope, func() time.Time { return *stamp }, true)
	if err := log.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := pipelineRecords(t, home); len(got) != before {
		t.Errorf("maintenance that was cut off added records: %v", got[before:])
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
			for _, name := range []string{"hook-maintenance.json", "tamper.json"} {
				if _, err := os.Stat(filepath.Join(home, "state", name)); !os.IsNotExist(err) {
					t.Errorf("maintenance wrote %s without the lock: %v", name, err)
				}
			}
		})
	}
}
