// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/discover/gitindex"
)

// TestBenchrepoOpenProbe runs only through the benchrepo test's Go overlay.
func TestBenchrepoOpenProbe(t *testing.T) {
	dir := os.Getenv("SECRUNA_BENCH_ROOT")
	data, err := os.ReadFile(os.Getenv("SECRUNA_BENCH_OPENS"))
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	if err := json.Unmarshal(data, &want); err != nil {
		t.Fatal(err)
	}
	ix := gitindex.Load(t.Context(), dir)
	if ix.State != gitindex.StateRead {
		t.Fatal("fixture index unreadable")
	}
	patterns := RepoPatterns(Table())
	if os.Getenv("SECRUNA_BENCH_EXTRA") == "reject_extra_open" {
		// Negative control: an actual read of a source file must fail the same
		// assertion, regardless of privileges or host permission semantics.
		patterns = append(patterns, Pattern{Path: "src/file-00000.go"})
	}
	res, calls := walkCounted(t, WalkConfig{Patterns: patterns, Tracked: ix.Tracked}, dir)
	got := calls.ops("open")
	slices.Sort(got)
	slices.Sort(want)
	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("opened files mismatch (-want +got): %s", diff)
	}
	if res.FilesExamined != 10000 || !res.Complete {
		t.Fatalf("examined=%d complete=%v", res.FilesExamined, res.Complete)
	}
	t.Logf("examined=%d opened=%d; exact candidate open list matched", res.FilesExamined, len(got))
}
