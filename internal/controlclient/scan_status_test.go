// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLastScanUpload: the last scan upload round-trips; an invalid record is refused and a file that cannot be
// parsed is an error, never an absent upload.
func TestLastScanUpload(t *testing.T) {
	home := t.TempDir()
	if got, err := ReadScanUploads(t.Context(), home); err != nil || got.Last != nil || got.Sent() != nil {
		t.Fatalf("absent: %+v, %v", got, err)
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
	if got, err := ReadScanUploads(t.Context(), home); err != nil || got.Last == nil || *got.Last != want {
		t.Fatalf("read %+v, %v; want %v", got, err, want)
	}
	if err := os.WriteFile(filepath.Join(home, "state", "scan-upload.json"), []byte(`{"last":{"at":"x","status":"sent"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadScanUploads(t.Context(), home); err == nil {
		t.Fatalf("an invalid record read as %+v", got)
	}
}

// TestLastSentScanUpload: an attempt that was not sent keeps the last sent upload beside it, also from a record
// that holds only the last attempt; a sent upload replaces both, and an unreadable record too.
func TestLastSentScanUpload(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, "state", "scan-upload.json")
	record := func(u LastScanUpload) ScanUploads {
		t.Helper()
		if err := RecordScanUpload(t.Context(), home, u); err != nil {
			t.Fatal(err)
		}
		got, err := ReadScanUploads(t.Context(), home)
		if err != nil || got.Last == nil || *got.Last != u {
			t.Fatalf("read %+v, %v; want last %v", got, err, u)
		}
		return got
	}
	queued := LastScanUpload{At: "2026-12-14T11:00:00Z", Status: "queued"}
	failed := LastScanUpload{At: "2026-12-14T12:00:00Z", Status: "failed"}
	sent := LastScanUpload{At: "2026-12-14T10:00:00Z", ID: "scn_01jd3m9x7k2q4w8e6r5t1y0v9z", Status: "sent"}
	if got := record(queued); got.Sent() != nil {
		t.Fatalf("a queued upload counts as sent: %+v", got.Sent())
	}
	if err := os.WriteFile(path, []byte(`{"last":{"at":"2026-12-14T10:00:00Z","id":"scn_01jd3m9x7k2q4w8e6r5t1y0v9z","status":"sent"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, attempt := range []LastScanUpload{queued, failed} {
		if got := record(attempt); got.Sent() == nil || *got.Sent() != sent {
			t.Fatalf("after %s: last sent %+v, want %+v", attempt.Status, got.Sent(), sent)
		}
	}
	for _, bad := range []string{
		"{",
		`{"last":{"at":"2026-12-14T11:00:00Z","status":"queued"},"last_sent":null}`,
		`{"last":{"at":"2026-12-14T11:00:00Z","status":"queued"},"last_sent":{"at":"2026-12-14T10:00:00Z","status":"failed"}}`,
		`{"last_sent":{"at":"2026-12-14T10:00:00Z","status":"sent"}}`,
	} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := ReadScanUploads(t.Context(), home); err == nil {
			t.Errorf("%s read as %+v", bad, got)
		}
		if RecordScanUpload(t.Context(), home, queued) == nil {
			t.Errorf("%s was replaced by a queued attempt: the last sent upload is lost silently", bad)
		}
		later := sent
		later.At = "2026-12-14T13:00:00Z"
		if got := record(later); *got.Sent() != later || got.LastSent != nil {
			t.Errorf("after a sent upload: %+v", got)
		}
	}
}

// TestScanUploadRecordSweep: every truncation and byte substitution of a record, and size and depth bombs, yield
// an error or valid uploads, never a panic. A deterministic sweep: a Fuzz function needs an entry in the nightly
// workflow.
func TestScanUploadRecordSweep(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	check := func(raw []byte) (read bool) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(home, "state", "scan-upload.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := ReadScanUploads(t.Context(), home)
		if err != nil {
			if got != (ScanUploads{}) {
				t.Fatalf("%.200q: error with a record %+v", raw, got)
			}
			return false
		}
		if got.Last != nil && !got.Last.valid() || got.Sent() != nil && (!got.Sent().valid() || got.Sent().Status != "sent") {
			t.Fatalf("%.200q read as the invalid %+v", raw, got)
		}
		return true
	}
	seed := []byte(`{"last":{"at":"2026-12-14T11:00:00Z","status":"queued"},"last_sent":{"at":"2026-12-14T10:00:00Z","id":"scn_01jd3m9x7k2q4w8e6r5t1y0v9z","status":"sent"}}`)
	if !check(seed) {
		t.Fatal("the seed record is refused")
	}
	for i := range seed {
		if check(seed[:i]) {
			t.Errorf("a record cut at byte %d was read", i)
		}
		for _, b := range []byte("\x00\"\\{}[],:9zZ \xff") {
			v := bytes.Clone(seed)
			v[i] = b
			check(v)
		}
	}
	for _, bomb := range []string{strings.Repeat("[", 1<<15), `{"last":` + strings.Repeat("[", 40) + strings.Repeat("]", 40) + "}", `{"x":"` + strings.Repeat("a", 64<<10) + `"}`} {
		if check([]byte(bomb)) {
			t.Errorf("a bomb of %d bytes was read", len(bomb))
		}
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
