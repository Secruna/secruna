// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"

	"github.com/google/go-cmp/cmp"
)

const appliedText, modifiedText = `{"a":1}`, `{"a":2}`

// touchedFiles writes a manifest of n files that were touched after apply; the file with the
// index modified has another content of the same size.
func touchedFiles(t *testing.T, home string, n, modified int) []string {
	t.Helper()
	paths, files := make([]string, 0, n), make([]any, 0, n)
	for i := range n {
		path, text := filepath.Join(home, fmt.Sprintf("file-%d.json", i)), appliedText
		if i == modified {
			text = modifiedText
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, path)
		files = append(files, map[string]any{"path": path, "written_size": len(appliedText), "written_mtime_ns": 1, "written_sha256": policy.Digest([]byte(appliedText))})
	}
	manifest := map[string]any{"schema": "secruna.applied/v1", "installs": []any{map[string]any{"client": "claude-code", "files": files}}}
	if err := writeState(t.Context(), filepath.Join(home, "state", "applied.json"), manifest); err != nil {
		t.Fatal(err)
	}
	return paths
}

// A check that no single hook has the time to finish still ends: every hook keeps the file it
// read, and the next one goes on behind it.
func TestTamperFindingsResumeAfterCutOff(t *testing.T) {
	home := t.TempDir()
	paths := touchedFiles(t, home, 3, 1)
	var saved []checkedFile
	hook := func() ([]schema.TamperFinding, bool) {
		gate := newWriteGate(t.Context())
		defer gate.close()
		memo := &hashMemo{gate: gate, known: saved, save: func(_ context.Context, files []checkedFile) {
			saved = slices.Clone(files)
			gate.cancel() // the time of this hook is up while it reads its first file
		}}
		findings := tamperFindings(gate.ctx, home, memo)
		return findings, gate.ctx.Err() == nil
	}
	for i := range paths {
		if _, complete := hook(); complete || len(saved) != i+1 {
			t.Fatalf("hook %d: complete=%t, %d files kept, want %d", i, complete, len(saved), i+1)
		}
	}
	findings, complete := hook()
	// The path of a finding is redacted, which a random temporary directory can trigger.
	if !complete || len(findings) != 1 || findings[0].State != "modified" {
		t.Fatalf("complete=%t findings=%v, want one modified file", complete, findings)
	}
	for i, f := range saved {
		if f.Path != paths[i] || f.Modified != (i == 1) {
			t.Errorf("kept file %d: %+v", i, f)
		}
	}
}

// The schedule file keeps what the check read, drops what no longer applies, and still reports
// that it was unreadable when the check that found this was cut off.
func TestMaintenanceKeepsCheckedFiles(t *testing.T) {
	home, log, envelope, stamp := maintenanceFixture(t)
	paths := touchedFiles(t, home, 2, 1)
	file := filepath.Join(home, "state", maintenanceFile)
	entry := func(path, base string) checkedFile {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return checkedFile{Path: path, BaseSHA256: base, Size: info.Size(), MtimeNS: info.ModTime().UnixNano()}
	}
	base := policy.Digest([]byte(appliedText))
	stale := entry(paths[1], base) // says unmodified, for an older state of the file
	stale.MtimeNS--
	otherBase := entry(paths[1], policy.Digest([]byte("other"))) // and for an older manifest
	if err := writeState(t.Context(), file, maintenanceState{Unreadable: true, Checked: []checkedFile{stale, otherBase}}); err != nil {
		t.Fatal(err)
	}
	maintenance(newWriteGate(t.Context()), home, log, envelope, func() time.Time { return *stamp }, false)
	if diff := cmp.Diff([]string{"unreadable", "modified"}, tamperStates(pipelineRecords(t, home))); diff != "" {
		t.Errorf("findings (-want +got): %s", diff)
	}
	var got maintenanceState
	if present, err := readState(t.Context(), file, &got); err != nil || !present {
		t.Fatalf("schedule: present=%t err=%v", present, err)
	}
	modified := entry(paths[1], base)
	modified.Modified = true
	if diff := cmp.Diff([]checkedFile{entry(paths[0], base), modified}, got.Checked); diff != "" || got.Unreadable {
		t.Errorf("unreadable=%t, kept files (-want +got): %s", got.Unreadable, diff)
	}
}
