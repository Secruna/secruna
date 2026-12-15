// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"os"
	"path/filepath"
	"testing"
)

// TestLastScanUpload: the last scan upload round-trips; an invalid record is refused and a file that cannot be
// parsed is an error, never an absent upload.
func TestLastScanUpload(t *testing.T) {
	home := t.TempDir()
	if got, err := ReadLastScanUpload(t.Context(), home); err != nil || got != nil {
		t.Fatalf("absent: %v, %v", got, err)
	}
	for _, bad := range []LastScanUpload{
		{At: "2026-12-14T10:00:00Z", Status: "clean"},
		{At: "yesterday", Status: "sent"},
		{At: "2026-12-14T10:00:00Z", ID: "scn_x", Status: "sent"},
	} {
		if RecordScanUpload(t.Context(), home, bad) == nil {
			t.Errorf("recorded the invalid %+v", bad)
		}
	}
	want := LastScanUpload{At: "2026-12-14T10:00:00Z", ID: "scn_01jd3m9x7k2q4w8e6r5t1y0v9z", Status: "sent"}
	if err := RecordScanUpload(t.Context(), home, want); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadLastScanUpload(t.Context(), home); err != nil || got == nil || *got != want {
		t.Fatalf("read %v, %v; want %v", got, err, want)
	}
	if err := os.WriteFile(filepath.Join(home, "state", "scan-upload.json"), []byte(`{"last":{"at":"x","status":"sent"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadLastScanUpload(t.Context(), home); err == nil {
		t.Fatalf("an invalid record read as %v", got)
	}
}

// TestReadSyncSummary: the last sync and the upload cursor of state/sync.json; absent is zero, invalid an error.
func TestReadSyncSummary(t *testing.T) {
	home := t.TempDir()
	if got, err := ReadSyncSummary(t.Context(), home); err != nil || got != (SyncSummary{}) {
		t.Fatalf("absent: %v, %v", got, err)
	}
	if err := os.MkdirAll(filepath.Join(home, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "state", "sync.json"), []byte(`{"last_sync_at":"2026-12-14T09:55:00Z","uploaded_through_seq":42}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadSyncSummary(t.Context(), home); err != nil || got != (SyncSummary{LastSyncAt: "2026-12-14T09:55:00Z", UploadedThroughSeq: 42}) {
		t.Fatalf("read %v, %v", got, err)
	}
	if err := os.WriteFile(filepath.Join(home, "state", "sync.json"), []byte(`{"uploaded_through_seq":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSyncSummary(t.Context(), home); err == nil {
		t.Fatal("an invalid sync state was read")
	}
}
