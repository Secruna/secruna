// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package config_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/config"
)

func store(t *testing.T) config.Store {
	t.Helper()
	return config.Store{Path: filepath.Join(t.TempDir(), "home", "config.yaml")}
}

// TestRegistry: the registry is closed, sorted and holds exactly the keys of the design.
func TestRegistry(t *testing.T) {
	t.Parallel()
	var names []string
	for _, k := range config.Keys() {
		names = append(names, k.Name)
		if !k.Valid(k.Default) {
			t.Errorf("%s: default %q is not a valid value", k.Name, k.Default)
		}
	}
	want := []string{"control.scan_upload", "log.detail", "log.durability", "log.retention_days"}
	if diff := cmp.Diff(want, names); diff != "" {
		t.Errorf("keys (-want +got):\n%s", diff)
	}
	if _, ok := config.Lookup("control.nope"); ok {
		t.Error("an unknown key was found")
	}
	k, _ := config.Lookup("log.retention_days")
	for v, want := range map[string]bool{"1": true, "30": true, "365": true, "0": false, "366": false, "+5": false, "05": false, " 5": false, "x": false, "": false} {
		if k.Valid(v) != want {
			t.Errorf("log.retention_days %q valid %v, want %v", v, !want, want)
		}
	}
	k, _ = config.Lookup("control.scan_upload")
	for v, want := range map[string]bool{"on": true, "off": true, "maybe": false, "ON": false, "false": false, "": false} {
		if k.Valid(v) != want {
			t.Errorf("control.scan_upload %q valid %v, want %v", v, !want, want)
		}
	}
}

// TestSources: an absent file gives every default; a set value is from the user; unset
// returns the default; a lock wins over the user's file and is refused with its source named.
func TestSources(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := store(t)
	got, err := s.Get(ctx, "control.scan_upload")
	if err != nil || got.String() != "on (default)" {
		t.Fatalf("absent file: %v %v, want on (default)", got, err)
	}
	if _, err := os.Stat(s.Path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("get created the file: %v", err)
	}
	if err := s.Set(ctx, "control.scan_upload", "off"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Get(ctx, "control.scan_upload"); got.String() != "off (user)" {
		t.Errorf("after set: %s, want off (user)", got)
	}
	if err := s.Set(ctx, "log.retention_days", "90"); err != nil {
		t.Fatal(err)
	}
	list, err := s.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, v := range list {
		lines = append(lines, v.Key+" "+v.String())
	}
	want := []string{
		"control.scan_upload off (user)", "log.detail standard (default)",
		"log.durability normal (default)", "log.retention_days 90 (user)",
	}
	if diff := cmp.Diff(want, lines); diff != "" {
		t.Errorf("list (-want +got):\n%s", diff)
	}
	if err := s.Unset(ctx, "control.scan_upload"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Get(ctx, "control.scan_upload"); got.String() != "on (default)" {
		t.Errorf("after unset: %s, want on (default)", got)
	}
	if err := s.Unset(ctx, "control.scan_upload"); err != nil {
		t.Errorf("unset of an unset key: %v", err)
	}

	locked := s
	locked.Locks = []config.Value{{Key: "control.scan_upload", Value: "on", Source: config.SourceOrganisation}}
	if got, _ := locked.Get(ctx, "control.scan_upload"); got.String() != "on (organisation)" {
		t.Errorf("locked: %s, want on (organisation)", got)
	}
	before := read(t, s.Path)
	for _, op := range []func() error{
		func() error { return locked.Set(ctx, "control.scan_upload", "off") },
		func() error { return locked.Unset(ctx, "control.scan_upload") },
	} {
		var le *config.LockedError
		err := op()
		if !errors.As(err, &le) || le.Source != config.SourceOrganisation || !strings.Contains(err.Error(), "organisation") {
			t.Errorf("locked key: %v, want a LockedError naming the organisation", err)
		}
	}
	if read(t, s.Path) != before {
		t.Error("a refused change modified the file")
	}

	// The organisation's lock names the organisation in the refusal, hides the stored value while it holds, and
	// leaves it in the file for the time after.
	if err := s.Set(ctx, "control.scan_upload", "off"); err != nil {
		t.Fatal(err)
	}
	enforced := s
	enforced.Locks = config.OrganisationLocks(true, "acme")
	var le *config.LockedError
	if err := enforced.Set(ctx, "control.scan_upload", "off"); !errors.As(err, &le) || le.By != "acme" || le.Source != config.SourceOrganisation {
		t.Errorf("enforced: %v, want a LockedError by acme", err)
	}
	if got, _ := enforced.Get(ctx, "control.scan_upload"); got.String() != "on (organisation)" {
		t.Errorf("enforced: %s, want on (organisation)", got)
	}
	enforced.Locks = config.OrganisationLocks(false, "acme")
	if got, _ := enforced.Get(ctx, "control.scan_upload"); got.String() != "off (user)" {
		t.Errorf("after the lock: %s, want off (user)", got)
	}
}

// TestRefusals: an unknown key or value is refused, and the file is left byte for byte.
func TestRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := store(t)
	if err := s.Set(ctx, "control.scan_upload", "off"); err != nil {
		t.Fatal(err)
	}
	before := read(t, s.Path)
	for _, tc := range []struct {
		key, value string
		want       error
	}{
		{"control.nope", "1", config.ErrUnknownKey},
		{"control.scan_upload", "maybe", config.ErrInvalidValue},
		{"log.retention_days", "0", config.ErrInvalidValue},
		{"log.detail", "everything", config.ErrInvalidValue},
		{"", "on", config.ErrUnknownKey},
	} {
		err := s.Set(ctx, tc.key, tc.value)
		if !errors.Is(err, tc.want) {
			t.Errorf("set %q %q: %v, want %v", tc.key, tc.value, err, tc.want)
		}
		// The error never echoes the input (SEC-4).
		for _, input := range []string{"nope", "maybe", "everything"} {
			if strings.Contains(errText(err), input) {
				t.Errorf("set %q %q: the error %q echoes the input", tc.key, tc.value, errText(err))
			}
		}
	}
	if err := s.Unset(ctx, "control.nope"); !errors.Is(err, config.ErrUnknownKey) {
		t.Errorf("unset unknown: %v", err)
	}
	if _, err := s.Get(ctx, "control.nope"); !errors.Is(err, config.ErrUnknownKey) {
		t.Errorf("get unknown: %v", err)
	}
	if read(t, s.Path) != before {
		t.Error("a refused change modified the file")
	}
}

// TestInvalidFile: a file that does not parse, is too large, or holds an unknown key, an
// invalid value, an alias or a duplicate key is an error for every operation, never a default,
// and set leaves it unchanged.
func TestInvalidFile(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, text := range map[string]string{
		"not yaml":        "control: [\n",
		"unknown key":     "control:\n  nope: \"1\"\n",
		"unknown table":   "acme:\n  x: \"1\"\n",
		"invalid value":   "control:\n  scan_upload: \"maybe\"\n",
		"bool value":      "control:\n  scan_upload: false\n",
		"null value":      "control:\n  scan_upload:\n",
		"alias":           "a: &x\n  scan_upload: \"off\"\ncontrol: *x\n",
		"duplicate":       "control:\n  scan_upload: \"off\"\n  scan_upload: \"on\"\n",
		"dup table":       "control:\n  scan_upload: \"off\"\ncontrol:\n  scan_upload: \"on\"\n",
		"list":            "- a\n",
		"second document": "control:\n  scan_upload: \"on\"\n---\ncontrol:\n  scan_upload: \"off\"\n",
		"second broken":   "control:\n  scan_upload: \"on\"\n---\n[\n",
		"scalar table":    "control: \"off\"\n",
		"too large":       "# " + strings.Repeat("x", 70<<10) + "\n",
	} {
		s := store(t)
		write(t, s.Path, text)
		if v, err := s.Get(ctx, "control.scan_upload"); !errors.Is(err, config.ErrInvalidFile) {
			t.Errorf("%s: get %v %v, want ErrInvalidFile", name, v, err)
		}
		if _, err := s.List(ctx); !errors.Is(err, config.ErrInvalidFile) {
			t.Errorf("%s: list %v, want ErrInvalidFile", name, err)
		}
		if err := s.Set(ctx, "log.detail", "full"); !errors.Is(err, config.ErrInvalidFile) {
			t.Errorf("%s: set %v, want ErrInvalidFile", name, err)
		}
		if read(t, s.Path) != text {
			t.Errorf("%s: set changed an invalid file", name)
		}
	}
	s := store(t)
	write(t, s.Path, "# only a comment\n")
	if v, err := s.Get(ctx, "log.detail"); err != nil || v.String() != "standard (default)" {
		t.Errorf("comment-only file: %v %v", v, err)
	}
	write(t, s.Path, "")
	if v, err := s.Get(ctx, "log.detail"); err != nil || v.String() != "standard (default)" {
		t.Errorf("empty file: %v %v", v, err)
	}
	write(t, s.Path, "control:\n  scan_upload: off\nlog:\n  retention_days: 7\n")
	if v, err := s.Get(ctx, "log.retention_days"); err != nil || v.String() != "7 (user)" {
		t.Errorf("hand-written file: %v %v", v, err)
	}
}

// TestAtomicWrite: the file is replaced through a temporary file in the same directory with
// mode 0600, no temporary file is left, and the written text is deterministic.
func TestAtomicWrite(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := store(t)
	write(t, s.Path, "log:\n  detail: \"full\"\n")
	if runtime.GOOS != "windows" {
		if err := os.Chmod(s.Path, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old, err := os.Stat(s.Path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set(ctx, "log.retention_days", "30"); err != nil {
		t.Fatal(err)
	}
	replaced, err := os.Stat(s.Path)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(old, replaced) {
		t.Error("set overwrote the old file instead of replacing it")
	}
	if err := s.Set(ctx, "control.scan_upload", "off"); err != nil {
		t.Fatal(err)
	}
	want := "# secruna configuration; change it with: secruna config set|unset <key>\n" +
		"control:\n  scan_upload: \"off\"\nlog:\n  detail: \"full\"\n  retention_days: 30\n"
	if diff := cmp.Diff(want, read(t, s.Path)); diff != "" {
		t.Errorf("file (-want +got):\n%s", diff)
	}
	entries, err := os.ReadDir(filepath.Dir(s.Path))
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]string{"config.yaml", "state"}, names(entries)); diff != "" { // state holds the lock
		t.Errorf("directory (-want +got):\n%s", diff)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(s.Path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("mode %v %v, want 0600", info.Mode().Perm(), err)
		}
	}
	for _, k := range []string{"control.scan_upload", "log.detail", "log.retention_days"} {
		if err := s.Unset(ctx, k); err != nil {
			t.Fatal(err)
		}
	}
	if got := read(t, s.Path); got != "# secruna configuration; change it with: secruna config set|unset <key>\n" {
		t.Errorf("after unsetting every key: %q", got)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func names(entries []os.DirEntry) []string {
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	slices.Sort(out)
	return out
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
