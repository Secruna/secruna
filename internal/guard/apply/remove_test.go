// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/policy"
)

// applyFixture applies the baseline in enforce to the fixture's settings and returns the applied bytes.
func applyFixture(t *testing.T, f fixture) []byte {
	t.Helper()
	if _, err := Apply(t.Context(), f.options(), []InstallPlan{f.claudePlan(t, policy.ModeEnforce, "2.1.300")}); err != nil {
		t.Fatal(err)
	}
	return readFile(t, f.settings)
}

// TestRemoveEditedAfterApply: acceptance 2. An unrelated key edited between apply and remove is kept, every Guard
// element is removed, the message is printed and guard.removed carries byte_identical false.
func TestRemoveEditedAfterApply(t *testing.T) {
	f := newFixture(t)
	original := readFile(t, f.settings)
	applied := applyFixture(t, f)
	edit := func(b []byte) []byte {
		return bytes.Replace(b, []byte(`"model": "opus"`), []byte(`"model": "sonnet"`), 1)
	}
	if err := os.WriteFile(f.settings, edit(applied), 0o644); err != nil {
		t.Fatal(err)
	}
	var logged []event.Removed
	res, err := Remove(t.Context(), RemoveOptions{Home: f.home, Now: fixedNow, Roots: f.roots, Log: func(_ context.Context, r event.Removed) error {
		logged = append(logged, r)
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(edit(original)), string(readFile(t, f.settings))); diff != "" {
		t.Errorf("remove after an edit (-want +got):\n%s", diff)
	}
	want := f.settings + ": restored Guard's changes only; the file was edited after apply, so it differs from the original"
	if !strings.Contains(res.Output, want) || res.ByteIdentical {
		t.Errorf("output %q, byte identical %t; want the edited-file message and false", res.Output, res.ByteIdentical)
	}
	if diff := cmp.Diff([]event.Removed{{Clients: []string{"claude-code"}, Scope: "user", ByteIdentical: false}}, logged); diff != "" {
		t.Errorf("guard.removed (-want +got):\n%s", diff)
	}
	m, err := loadManifest(f.manifestPath())
	if err != nil || len(m.Installs) != 0 || m.Revision != 2 {
		t.Errorf("manifest after remove: %+v, %v; want no install at revision 2", m, err)
	}
}

// TestRemoveValidationFailureRestores: acceptance 3. A remove whose written result fails validation puts the
// pre-remove bytes back, keeps the manifest and the backups, and returns ErrRemoveRolledBack (the command exits 2).
func TestRemoveValidationFailureRestores(t *testing.T) {
	for _, edited := range []bool{false, true} {
		t.Run(map[bool]string{false: "unchanged", true: "edited"}[edited], func(t *testing.T) {
			f := newFixture(t)
			applied := applyFixture(t, f)
			if edited {
				applied = append(applied, '\n')
				if err := os.WriteFile(f.settings, applied, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			manifest := readFile(t, f.manifestPath())
			backups := entries(t, filepath.Join(f.home, "state", "backups"))
			opt := RemoveOptions{Home: f.home, Now: fixedNow, Roots: f.roots, fault: func(step, _ string) error {
				if step == stepValidate {
					return errors.New("injected: the client's parser rejects the file")
				}
				return nil
			}}
			_, err := Remove(t.Context(), opt)
			if !errors.Is(err, ErrRemoveRolledBack) {
				t.Fatalf("err = %v, want ErrRemoveRolledBack", err)
			}
			if got := readFile(t, f.settings); !bytes.Equal(got, applied) {
				t.Errorf("pre-remove bytes not restored:\n%s", got)
			}
			if !bytes.Equal(readFile(t, f.manifestPath()), manifest) {
				t.Error("a failed remove changed the manifest")
			}
			if diff := cmp.Diff(backups, entries(t, filepath.Join(f.home, "state", "backups"))); diff != "" {
				t.Errorf("a failed remove changed the backups (-before +after):\n%s", diff)
			}
		})
	}
}

// TestRemoveThroughSymlink: acceptance 4. A symbolic-link settings file is written through to its target by apply
// and restored through it by remove; the link itself is never replaced.
func TestRemoveThroughSymlink(t *testing.T) {
	f := newFixture(t)
	original := readFile(t, f.settings)
	target := filepath.Join(f.cfg, "dotfiles", "settings.json")
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(f.settings, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, f.settings); err != nil {
		t.Fatal(err)
	}
	isLink := func() {
		t.Helper()
		if got, err := os.Readlink(f.settings); err != nil || got != target {
			t.Fatalf("settings.json is no longer the link to %s: %q, %v", target, got, err)
		}
	}
	if applied := applyFixture(t, f); bytes.Equal(applied, original) {
		t.Fatal("apply did not write through the link")
	}
	isLink()
	if res, err := Remove(t.Context(), RemoveOptions{Home: f.home, Now: fixedNow, Roots: f.roots}); err != nil || !res.ByteIdentical {
		t.Fatalf("remove: %+v, %v", res, err)
	}
	isLink()
	if got := readFile(t, target); !bytes.Equal(got, original) {
		t.Errorf("target not restored:\n%s", got)
	}
}

// TestRemoveRefusesUnreadableManifest: an unparsable manifest refuses and changes no file (fail closed).
func TestRemoveRefusesUnreadableManifest(t *testing.T) {
	f := newFixture(t)
	applied := applyFixture(t, f)
	if err := os.WriteFile(f.manifestPath(), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Remove(t.Context(), RemoveOptions{Home: f.home, Now: fixedNow, Roots: f.roots}); !errors.Is(err, ErrRefused) {
		t.Fatalf("err = %v, want ErrRefused", err)
	}
	if !bytes.Equal(readFile(t, f.settings), applied) {
		t.Error("a refused remove changed the settings")
	}
}

// roots is the expected configuration root of every fixture install: the fixture user's directory.
func (f fixture) roots(Install) []string { return []string{filepath.Join(f.dir, "user")} }

// TestRemoveRefusesOutsideRoot: §11.3 with §11.1 step 7.1 (SEC-33). A file whose directory became a symbolic link
// to a place outside the configuration root after apply is neither restored nor deleted; without roots remove
// refuses too (fail closed).
func TestRemoveRefusesOutsideRoot(t *testing.T) {
	f := newFixture(t)
	applied := applyFixture(t, f)
	moved := filepath.Join(f.dir, "elsewhere", ".claude")
	if err := os.MkdirAll(filepath.Dir(moved), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(f.cfg, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, f.cfg); err != nil {
		t.Fatal(err)
	}
	manifest := readFile(t, f.manifestPath())
	for i, roots := range []func(Install) []string{func(Install) []string { return []string{f.cfg} }, f.roots, nil} {
		name := []string{"configuration root", "outside", "no roots"}[i]
		_, err := Remove(t.Context(), RemoveOptions{Home: f.home, Now: fixedNow, Roots: roots})
		if !errors.Is(err, ErrRefused) {
			t.Fatalf("%s: err = %v, want ErrRefused", name, err)
		}
		if !bytes.Equal(readFile(t, filepath.Join(moved, "settings.json")), applied) || !bytes.Equal(readFile(t, f.manifestPath()), manifest) {
			t.Fatalf("%s: a refused remove changed a file", name)
		}
	}
}

// TestRemoveSystemDirOwnership: §11.3 with §11.1 step 7.1 (SEC-33). At system scope a directory between the root
// and the file that group or others may write refuses the remove; once fixed the remove is byte-identical.
func TestRemoveSystemDirOwnership(t *testing.T) {
	root := filepath.Join(t.TempDir(), "fs")
	ip := roundTripPlan(t, root, "claude-code", "system")
	f := fixture{home: filepath.Join(t.TempDir(), "secruna")}
	if _, err := Apply(t.Context(), f.options(), []InstallPlan{ip}); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(ip.Files[0].Path)
	applied := readFile(t, ip.Files[0].Path)
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	opt := RemoveOptions{Home: f.home, Now: fixedNow, Roots: func(Install) []string { return []string{root} }}
	if _, err := Remove(t.Context(), opt); !errors.Is(err, ErrRefused) {
		t.Fatalf("err = %v, want ErrRefused", err)
	}
	if !bytes.Equal(readFile(t, ip.Files[0].Path), applied) {
		t.Fatal("a refused remove changed the file")
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if res, err := Remove(t.Context(), opt); err != nil || !res.ByteIdentical {
		t.Fatalf("remove: %+v, %v", res, err)
	}
}
