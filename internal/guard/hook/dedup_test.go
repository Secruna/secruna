// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

func TestDedupWindowAndAnswer(t *testing.T) {
	now := time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "events"), 0o700); err != nil {
		t.Fatal(err)
	}
	key := dedupKey("claude-code", "call-1", "PreToolUse", "", "")
	want := dedupRecord{CreatedAt: now, Result: Result{Outcome: Deny, Resolution: ResolutionNone, Message: "blocked"}, RuleID: "default/other", EventID: "evt_00000000000000000000000001"}
	if err := saveDedup(t.Context(), home, key, want); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		age  time.Duration
		hit  bool
	}{
		{"new", 0, true}, {"inside", 10*time.Second - time.Nanosecond, true}, {"boundary", 10 * time.Second, false}, {"expired", time.Minute, false}, {"future", -time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, hit, err := loadDedup(t.Context(), home, key, now.Add(tc.age))
			if err != nil || hit != tc.hit {
				t.Fatalf("hit=%v err=%v", hit, err)
			}
			if hit {
				if diff := cmp.Diff(want, got); diff != "" {
					t.Fatal(diff)
				}
			}
		})
	}
}

func TestDedupCursorKey(t *testing.T) {
	key := dedupKey("cursor", "", "beforeShellExecution", "generation-1", "git status")
	if len(key) != 32 {
		t.Fatalf("key length=%d", len(key))
	}
	for _, other := range []string{
		dedupKey("cursor", "", "beforeShellExecution", "generation-2", "git status"),
		dedupKey("cursor", "", "beforeShellExecution", "generation-1", "git push"),
		dedupKey("cursor", "", "beforeReadFile", "generation-1", "git status"),
	} {
		if other == key {
			t.Fatal("distinct call collides")
		}
	}
	if dedupKey("cursor", "", "beforeShellExecution", "", "git status") != "" {
		t.Fatal("missing identity must not deduplicate")
	}
}
