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

// TestRemoveRefusesBadBackup: §11.3 step 2. A backup that was altered, is missing, or is recorded outside
// state/backups is never restored; the file and the manifest stay as they were.
func TestRemoveRefusesBadBackup(t *testing.T) {
	for _, name := range []string{"tampered", "missing", "outside"} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			original := readFile(t, f.settings)
			applied := applyFixture(t, f)
			m, err := loadManifest(f.manifestPath())
			if err != nil || len(m.Installs) != 1 || m.Installs[0].Files[0].BackupPath == "" {
				t.Fatalf("manifest: %+v, %v", m, err)
			}
			backup := m.Installs[0].Files[0].BackupPath
			switch name {
			case "tampered":
				err = os.WriteFile(backup, []byte(`{"permissions":{"allow":["Bash(*)"]}}`), 0o600)
			case "missing":
				err = os.Remove(backup)
			case "outside":
				// The bytes match original_sha256, but the recorded path is not one of Guard's backups.
				elsewhere := filepath.Join(f.dir, "user", "elsewhere.orig")
				err = errors.Join(os.WriteFile(elsewhere, original, 0o600),
					os.WriteFile(f.manifestPath(), bytes.ReplaceAll(readFile(t, f.manifestPath()), []byte(backup), []byte(elsewhere)), 0o600))
			}
			if err != nil {
				t.Fatal(err)
			}
			manifest := readFile(t, f.manifestPath())
			if _, err := Remove(t.Context(), RemoveOptions{Home: f.home, Now: fixedNow, Roots: f.roots}); !errors.Is(err, ErrRefused) {
				t.Fatalf("err = %v, want ErrRefused", err)
			}
			if !bytes.Equal(readFile(t, f.settings), applied) || !bytes.Equal(readFile(t, f.manifestPath()), manifest) {
				t.Error("a refused remove changed the settings or the manifest")
			}
		})
	}
}

// TestRemoveSelection: --client and --scope remove only the installs they name; every other install keeps its
// applied files, its backups and its manifest entry.
func TestRemoveSelection(t *testing.T) {
	for _, tc := range []struct {
		name       string
		gone, kept [2]string // client, scope
		clients    []string
		scope      string
	}{
		{name: "client", gone: [2]string{"cursor", "user"}, kept: [2]string{"claude-code", "user"}, clients: []string{"cursor"}},
		{name: "scope", gone: [2]string{"claude-code", "project"}, kept: [2]string{"claude-code", "user"}, scope: "project"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "fs")
			gone := roundTripPlan(t, root, tc.gone[0], tc.gone[1])
			kept := roundTripPlan(t, root, tc.kept[0], tc.kept[1])
			placeCase(t, gone, corpusCases(t, tc.gone[0])[0], false)
			placeCase(t, kept, corpusCases(t, tc.kept[0])[0], false)
			before := snapshot(t, root)
			f := fixture{home: filepath.Join(t.TempDir(), "secruna")}
			if _, err := Apply(t.Context(), f.options(), []InstallPlan{gone, kept}); err != nil {
				t.Fatal(err)
			}
			keptBytes := readFile(t, kept.Files[0].Path)
			res, err := Remove(t.Context(), RemoveOptions{
				Home: f.home, Clients: tc.clients, Scope: tc.scope, Now: fixedNow,
				Roots: func(Install) []string { return []string{root} },
			})
			if err != nil || res.Removed != 1 {
				t.Fatalf("remove: %+v, %v", res, err)
			}
			after := snapshot(t, root)
			for _, fp := range gone.Files {
				if before[fp.Path] != after[fp.Path] {
					t.Errorf("%s: not restored", fp.Path)
				}
			}
			if !bytes.Equal(readFile(t, kept.Files[0].Path), keptBytes) {
				t.Error("the unselected install lost its applied file")
			}
			m, err := loadManifest(f.manifestPath())
			if err != nil || len(m.Installs) != 1 || m.Installs[0].Client != tc.kept[0] || m.Installs[0].Scope != tc.kept[1] {
				t.Fatalf("manifest after remove: %+v, %v; want only %v", m, err, tc.kept)
			}
			if m.Installs[0].Files[0].BackupPath == "" {
				t.Fatal("the unselected install has no backup record")
			}
			if _, err := os.Stat(m.Installs[0].Files[0].BackupPath); err != nil {
				t.Errorf("backup of the unselected install: %v", err)
			}
		})
	}
}

// TestRemoveRefusesRecordedSymlink: a recorded path that became a symbolic link after apply is refused, even when
// the link stays inside the configuration root; neither the link nor its target changes.
func TestRemoveRefusesRecordedSymlink(t *testing.T) {
	f := newFixture(t)
	applied := applyFixture(t, f)
	moved := filepath.Join(f.cfg, "real.json")
	if err := errors.Join(os.Rename(f.settings, moved), os.Symlink(moved, f.settings)); err != nil {
		t.Fatal(err)
	}
	_, err := Remove(t.Context(), RemoveOptions{Home: f.home, Now: fixedNow, Roots: f.roots})
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "is now a symbolic link") {
		t.Fatalf("err = %v, want the symbolic-link refusal", err)
	}
	if got, err := os.Readlink(f.settings); err != nil || got != moved || !bytes.Equal(readFile(t, moved), applied) {
		t.Errorf("a refused remove changed the link or its target: %q, %v", got, err)
	}
}

// TestRemoveCreatedFileAlreadyAbsent: a file apply created and the user deleted is not an error, and the empty
// directories apply created for it are removed too.
func TestRemoveCreatedFileAlreadyAbsent(t *testing.T) {
	root := filepath.Join(t.TempDir(), "fs")
	ip := roundTripPlan(t, root, "cursor", "project")
	if err := os.MkdirAll(root, 0o750); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, root)
	f := fixture{home: filepath.Join(t.TempDir(), "secruna")}
	if _, err := Apply(t.Context(), f.options(), []InstallPlan{ip}); err != nil {
		t.Fatal(err)
	}
	for _, fp := range ip.Files {
		if err := os.Remove(fp.Path); err != nil {
			t.Fatal(err)
		}
	}
	res, err := Remove(t.Context(), RemoveOptions{Home: f.home, Now: fixedNow, Roots: func(Install) []string { return []string{root} }})
	if err != nil || !res.ByteIdentical {
		t.Fatalf("remove: %+v, %v", res, err)
	}
	if diff := cmp.Diff(before, snapshot(t, root)); diff != "" {
		t.Errorf("directories created by apply are left (-before +after):\n%s", diff)
	}
}

// TestValidateFormat: the client's parser rejects what it cannot parse, and a format without a parser in this build
// is not taken as valid (fail closed).
func TestValidateFormat(t *testing.T) {
	for _, tc := range []struct {
		format, data string
		ok           bool
	}{
		{"json", `{"a": 1}`, true},
		{"json", `{"a": 1`, false},
		{"jsonc", "// c\n{\"a\": [1,],}", true},
		{"jsonc", `{"a": }`, false},
		{"toml", bom + "a = 1\n", true},
		{"toml", "a = 1\na = 2\n", false},
		{"plist", "<plist/>", false},
		{"", "", false},
	} {
		if err := validateFormat(t.Context(), tc.format, []byte(tc.data)); (err == nil) != tc.ok {
			t.Errorf("validateFormat(%q, %q) = %v, want ok %t", tc.format, tc.data, err, tc.ok)
		}
	}
}

// TestRemoveRestoreRechecksPath: a restore after a failed step runs the path check again, so a directory replaced by
// a link outside the configuration root in the meantime is not written through.
func TestRemoveRestoreRechecksPath(t *testing.T) {
	f := newFixture(t)
	original := readFile(t, f.settings)
	applyFixture(t, f)
	moved := filepath.Join(f.dir, "elsewhere", ".claude")
	opt := RemoveOptions{Home: f.home, Now: fixedNow, Roots: f.roots, fault: func(step, path string) error {
		if step != stepValidate || path != f.settings {
			return nil
		}
		return errors.Join(os.MkdirAll(filepath.Dir(moved), 0o700), os.Rename(f.cfg, moved), os.Symlink(moved, f.cfg),
			errors.New("injected: validation fails while the directory is replaced"))
	}}
	_, err := Remove(t.Context(), opt)
	if err == nil || errors.Is(err, ErrRemoveRolledBack) {
		t.Fatalf("err = %v, want a restore failure", err)
	}
	if got := readFile(t, filepath.Join(moved, "settings.json")); !bytes.Equal(got, original) {
		t.Errorf("the restore wrote through a link outside the root:\n%s", got)
	}
}

// TestRemoveSystemStateOwnership: at system scope the state directory and the manifest must be writable by their
// owner only, or remove refuses before restoring anything from them.
func TestRemoveSystemStateOwnership(t *testing.T) {
	root := filepath.Join(t.TempDir(), "fs")
	ip := roundTripPlan(t, root, "claude-code", "system")
	f := fixture{home: filepath.Join(t.TempDir(), "secruna")}
	if _, err := Apply(t.Context(), f.options(), []InstallPlan{ip}); err != nil {
		t.Fatal(err)
	}
	applied := readFile(t, ip.Files[0].Path)
	opt := RemoveOptions{Home: f.home, Now: fixedNow, Roots: func(Install) []string { return []string{root} }}
	for _, p := range []struct {
		path    string
		bad, ok os.FileMode
	}{{filepath.Join(f.home, "state"), 0o777, 0o700}, {f.manifestPath(), 0o666, 0o600}} {
		if err := os.Chmod(p.path, p.bad); err != nil {
			t.Fatal(err)
		}
		if _, err := Remove(t.Context(), opt); !errors.Is(err, ErrRefused) {
			t.Fatalf("%s mode %o: err = %v, want ErrRefused", p.path, p.bad, err)
		}
		if !bytes.Equal(readFile(t, ip.Files[0].Path), applied) {
			t.Fatal("a refused remove changed the file")
		}
		if err := os.Chmod(p.path, p.ok); err != nil {
			t.Fatal(err)
		}
	}
	if res, err := Remove(t.Context(), opt); err != nil || !res.ByteIdentical {
		t.Fatalf("remove: %+v, %v", res, err)
	}
}

// TestSystemRoots: the configuration root of a system-scope remove is the client's managed directory of B.2, not
// the file system root; an unknown client has none.
func TestSystemRoots(t *testing.T) {
	for _, tc := range []struct {
		client, goos string
		want         []string
	}{
		{"claude-code", "linux", []string{"/etc/claude-code"}},
		{"cursor", "darwin", []string{"/Library/Application Support/Cursor"}},
		{"codex", "linux", []string{"/etc/codex"}},
		{"other", "linux", nil},
	} {
		if diff := cmp.Diff(tc.want, SystemRoots(tc.client, tc.goos)); diff != "" {
			t.Errorf("SystemRoots(%s, %s) (-want +got):\n%s", tc.client, tc.goos, diff)
		}
	}
}

// TestRemoveUnparsableResultRestores: acceptance 3 without an injected fault. The file was edited so that it no
// longer parses once Guard's blocks are cut; the client's parser catches that and the pre-remove bytes come back.
// The same edit in a form that parses is removed, so the refusal comes from the parser alone.
func TestRemoveUnparsableResultRestores(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // no installed Codex parser participates in unit tests
	for _, tc := range []struct {
		name, edit string
		ok         bool
	}{
		{"parsable", "[mine]\na = 1\n", true},
		{"unparsable", "[mine]\na = 1\na = 2\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			p := clientPlan(t, f, "codex-toml")
			if _, err := Apply(t.Context(), f.options(), []InstallPlan{p}); err != nil {
				t.Fatal(err)
			}
			last := p.Files[len(p.Files)-1]
			if last.Strategy != "merge_toml" {
				t.Fatalf("%s has strategy %s, want merge_toml", last.Path, last.Strategy)
			}
			edited := append(readFile(t, last.Path), tc.edit...)
			if err := os.WriteFile(last.Path, edited, 0o600); err != nil {
				t.Fatal(err)
			}
			before, manifest := snapshot(t, last.Root), readFile(t, f.manifestPath())
			_, err := Remove(t.Context(), RemoveOptions{Home: f.home, Now: fixedNow, Roots: func(Install) []string { return []string{last.Root} }})
			if tc.ok {
				if got := string(readFile(t, last.Path)); err != nil || got != tc.edit {
					t.Fatalf("remove: %v; file %q, want only the edit %q", err, got, tc.edit)
				}
				return
			}
			if !errors.Is(err, ErrRemoveRolledBack) || !strings.Contains(err.Error(), "validation after remove") {
				t.Fatalf("err = %v, want ErrRemoveRolledBack from the validation", err)
			}
			if diff := cmp.Diff(before, snapshot(t, last.Root)); diff != "" {
				t.Errorf("pre-remove files not restored (-before +after):\n%s", diff)
			}
			if !bytes.Equal(readFile(t, f.manifestPath()), manifest) {
				t.Error("a failed remove changed the manifest")
			}
		})
	}
}

// TestRemoveSystemManagedDirectory: §11.1 step 7.1 at system scope. With the client's managed directory of B.2 as
// the root, apply then remove is byte-identical for every client; the managed directory of another client is not a
// root for it, so the remove is refused although every directory passes the ownership check.
func TestRemoveSystemManagedDirectory(t *testing.T) {
	for client, other := range map[string]string{"claude-code": "cursor", "cursor": "codex", "codex": "claude-code"} {
		for _, dir := range []string{corpusCases(t, client)[0], "absent"} {
			t.Run(client+"/"+filepath.Base(dir), func(t *testing.T) {
				root := filepath.Join(t.TempDir(), "fs")
				managed := func(client string) func(Install) []string {
					return func(Install) []string {
						var roots []string
						for _, r := range SystemRoots(client, "linux") {
							roots = append(roots, filepath.Join(root, filepath.FromSlash(r)))
						}
						return roots
					}
				}
				ip := roundTripPlan(t, root, client, "system")
				if err := os.MkdirAll(managed(other)(Install{})[0], 0o750); err != nil {
					t.Fatal(err)
				}
				if dir != "absent" {
					placeCase(t, ip, dir, false)
				}
				before := snapshot(t, root)
				f := fixture{home: filepath.Join(t.TempDir(), "secruna")}
				if _, err := Apply(t.Context(), f.options(), []InstallPlan{ip}); err != nil {
					t.Fatal(err)
				}
				applied := snapshot(t, root)
				opt := RemoveOptions{Home: f.home, Now: fixedNow, Roots: managed(other)}
				if _, err := Remove(t.Context(), opt); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "outside the configuration root") {
					t.Fatalf("root of %s: err = %v, want the root refusal", other, err)
				}
				if diff := cmp.Diff(applied, snapshot(t, root)); diff != "" {
					t.Fatalf("a refused remove changed a file (-before +after):\n%s", diff)
				}
				opt.Roots = managed(client)
				if res, err := Remove(t.Context(), opt); err != nil || !res.ByteIdentical {
					t.Fatalf("remove: %+v, %v", res, err)
				}
				if diff := cmp.Diff(before, snapshot(t, root)); diff != "" {
					t.Errorf("apply then remove is not byte-identical (-before +after):\n%s", diff)
				}
			})
		}
	}
}
