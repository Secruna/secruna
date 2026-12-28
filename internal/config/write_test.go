// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestUnwritableDirectory injects a rename failure on every OS and at every privilege level.
func TestUnwritableDirectory(t *testing.T) {
	t.Parallel()
	s := Store{Path: filepath.Join(t.TempDir(), "config.yaml")}
	before := []byte("log:\n  detail: \"full\"\n")
	if err := os.WriteFile(s.Path, before, 0o600); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("replacement refused")
	called := false
	err := s.write(context.Background(), render(map[string]string{"log.detail": "minimal"}), func(from, to string) error {
		called = true
		if filepath.Dir(from) != filepath.Dir(to) || to != s.Path || from == to {
			t.Error("replacement must use a sibling temporary file")
		}
		staged, err := os.ReadFile(from)
		if err != nil {
			t.Fatal(err)
		}
		values, err := parse(staged)
		if err != nil || values["log.detail"] != "minimal" {
			t.Fatalf("staged file: %v %v", values, err)
		}
		return failure
	})
	if !called || !errors.Is(err, failure) {
		t.Fatalf("replacement failure: called=%v err=%v", called, err)
	}
	after, err := os.ReadFile(s.Path)
	if err != nil || string(after) != string(before) {
		t.Fatalf("old file changed: %q %v", after, err)
	}
	entries, err := os.ReadDir(filepath.Dir(s.Path))
	if err != nil || len(entries) != 1 || entries[0].Name() != "config.yaml" {
		t.Fatalf("temporary file leaked: %v %v", entries, err)
	}
}
