// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/selfprotect"
)

// TestDeviceHostEmptyManifestPaths (FR-3.18, guard-runtime §10.1): an applied.json whose binary
// and files[] carry empty path, resolved_path or backup_path strings yields the same protected
// set and the same built-in layer as the same host with those strings removed. An empty string
// never becomes a member (the home directory, the working directory, "/**"), so it cannot widen
// the scope guard. The manifest's one real file is still protected (the positive control).
func TestDeviceHostEmptyManifestPaths(t *testing.T) {
	t.Parallel()
	registration := filepath.Join(t.TempDir(), "registration.json")
	guardHome := t.TempDir()
	if err := os.MkdirAll(filepath.Join(guardHome, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	manifest := `{"schema":"secruna.applied/v1","binary":{"path":"","resolved_path":""},"installs":[{"files":[{"path":"` +
		registration + `","backup_path":""},{"path":"","backup_path":""}]}]}`
	if err := os.WriteFile(filepath.Join(guardHome, "state", "applied.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := selfprotect.DeviceHost("linux", "/home/dev", guardHome, nil)
	if err != nil {
		t.Fatalf("DeviceHost: %v", err)
	}
	h.Resolve = nil // compare the text of the set, not the temporary directory's links
	if !slices.Contains(h.Files, "") || !slices.Contains(h.Binary, "") {
		t.Fatalf("the fixture no longer carries empty manifest paths: binary %q, files %q", h.Binary, h.Files)
	}
	clean := h
	clean.Binary = slices.DeleteFunc(slices.Clone(h.Binary), func(s string) bool { return s == "" })
	clean.Files = slices.DeleteFunc(slices.Clone(h.Files), func(s string) bool { return s == "" })

	build := func(h selfprotect.Host) ([]string, []string) {
		t.Helper()
		set, err := selfprotect.Protected(h)
		if err != nil {
			t.Fatalf("Protected: %v", err)
		}
		doc, err := selfprotect.Builtin(h)
		if err != nil {
			t.Fatalf("Builtin: %v", err)
		}
		var programs []string
		for _, r := range doc.Rules {
			if r.ID == selfprotect.RuleCommandsBinary {
				programs = r.When.Program
			}
		}
		return set, programs
	}
	gotSet, gotPrograms := build(h)
	wantSet, wantPrograms := build(clean)
	if d := cmp.Diff(wantSet, gotSet); d != "" {
		t.Errorf("protected set with empty manifest paths (-without +with):\n%s", d)
	}
	if d := cmp.Diff(wantPrograms, gotPrograms); d != "" {
		t.Errorf("guard-commands-binary programs with empty manifest paths (-without +with):\n%s", d)
	}
	for _, g := range gotSet {
		if g == "" || g == "/**" || g == "**" || g == "/" || g == h.Home || g == h.Home+"/**" {
			t.Errorf("protected set holds %q, which widens the scope guard", g)
		}
	}
	if !slices.Contains(gotSet, registration) {
		t.Errorf("the manifest's registration %s is not protected: %v", registration, gotSet)
	}
}
