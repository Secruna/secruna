// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/pkg/policy"
)

var errInjected = errors.New("injected fault")

// twoFilePlan is the fixture plan with a second file that does not exist yet,
// in a directory that does not exist yet, so that rollback must delete a
// created file and a created directory as well as restore an existing file.
func (f fixture) twoFilePlan(t *testing.T) (InstallPlan, string) {
	t.Helper()
	plan := f.claudePlan(t, policy.ModeEnforce, "2.1.327")
	second := plan.Files[0]
	second.Path = filepath.Join(f.cfg, "extra", "settings.json")
	plan.Files = append(plan.Files, second)
	return plan, second.Path
}

// TestFaultAtEachWriteStepRestoresEverything: acceptance 2 (NFR-3.6, US-3.2
// row 4; §22 row "a failed validation restores the backup"). A fault at the
// backup, the temporary write, the rename or the post-write validation of
// either file leaves every client file byte-identical, removes created files
// and directories, exits with ErrRolledBack and writes no manifest.
func TestFaultAtEachWriteStepRestoresEverything(t *testing.T) {
	for _, step := range []string{stepBackup, stepTemp, stepRename, stepValidate} {
		for _, target := range []int{0, 1} {
			if step == stepBackup && target == 1 {
				continue // a created file has no original, so no backup step
			}
			t.Run(step+"/"+[]string{"existing", "created"}[target], func(t *testing.T) {
				f := newFixture(t)
				plan, created := f.twoFilePlan(t)
				before := fileState(t, filepath.Dir(f.cfg))
				opt := f.options()
				var hits int
				opt.fault = func(s, path string) error {
					if s == step && path == plan.Files[target].Path {
						hits++
						return errInjected
					}
					return nil
				}
				_, err := Apply(context.Background(), opt, []InstallPlan{plan})
				if !errors.Is(err, ErrRolledBack) {
					t.Fatalf("Apply error = %v, want ErrRolledBack", err)
				}
				if hits != 1 {
					t.Fatalf("fault hit %d times, want 1", hits)
				}
				after := fileState(t, filepath.Dir(f.cfg))
				delete(after, f.home) // the state directory: lock and backups
				for p := range after {
					if strings.HasPrefix(p, f.home+string(filepath.Separator)) {
						delete(after, p)
					}
				}
				if diff := cmp.Diff(before, after); diff != "" {
					t.Fatalf("client files not restored (-before +after):\n%s", diff)
				}
				if _, err := os.Stat(filepath.Dir(created)); !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("created directory left behind: %v", err)
				}
				if _, err := os.Stat(f.manifestPath()); !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("manifest written after a failure: %v", err)
				}
			})
		}
	}
}

// TestFaultKeepsEarlierManifest: a failed re-apply leaves the manifest of the
// earlier apply untouched.
func TestFaultKeepsEarlierManifest(t *testing.T) {
	f := newFixture(t)
	if _, err := Apply(context.Background(), f.options(), []InstallPlan{f.claudePlan(t, policy.ModeObserve, "2.1.327")}); err != nil {
		t.Fatalf("first Apply: %v", err)
	}
	manifest := readFile(t, f.manifestPath())
	settings := readFile(t, f.settings)
	opt := f.options()
	opt.fault = func(s, _ string) error {
		if s == stepRename {
			return errInjected
		}
		return nil
	}
	if _, err := Apply(context.Background(), opt, []InstallPlan{f.claudePlan(t, policy.ModeEnforce, "2.1.327")}); !errors.Is(err, ErrRolledBack) {
		t.Fatalf("Apply error = %v, want ErrRolledBack", err)
	}
	if diff := cmp.Diff(string(manifest), string(readFile(t, f.manifestPath()))); diff != "" {
		t.Fatalf("manifest changed (-before +after):\n%s", diff)
	}
	if diff := cmp.Diff(string(settings), string(readFile(t, f.settings))); diff != "" {
		t.Fatalf("settings changed (-before +after):\n%s", diff)
	}
}

// TestOriginalChangedDuringApply: §11.1 step 7.5. When the original changes
// between the read and the write on every attempt, the apply fails after three
// retries and keeps the other writer's bytes.
func TestOriginalChangedDuringApply(t *testing.T) {
	f := newFixture(t)
	opt := f.options()
	var n int
	opt.fault = func(s, path string) error {
		if s == stepRecheck {
			n++
			return os.WriteFile(path, []byte(strings.Repeat(" ", n)+"{}\n"), 0o644)
		}
		return nil
	}
	_, err := Apply(context.Background(), opt, []InstallPlan{f.claudePlan(t, policy.ModeObserve, "2.1.327")})
	if !errors.Is(err, ErrRolledBack) {
		t.Fatalf("Apply error = %v, want ErrRolledBack", err)
	}
	if n != 4 {
		t.Fatalf("re-checked %d times, want 4 (first attempt and three retries)", n)
	}
	if got := string(readFile(t, f.settings)); got != strings.Repeat(" ", n)+"{}\n" {
		t.Fatalf("other writer's bytes replaced: %q", got)
	}
}

// TestSymlinkOutsideRootRefused: SEC-33. A link whose target is outside the
// configuration root refuses the whole apply.
func TestSymlinkOutsideRootRefused(t *testing.T) {
	f := newFixture(t)
	outside := filepath.Join(f.dir, "outside.json")
	if err := os.Rename(f.settings, outside); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, f.settings); err != nil {
		t.Fatal(err)
	}
	original := readFile(t, outside)
	_, err := Apply(context.Background(), f.options(), []InstallPlan{f.claudePlan(t, policy.ModeObserve, "2.1.327")})
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("Apply error = %v, want a symbolic-link refusal", err)
	}
	if diff := cmp.Diff(string(original), string(readFile(t, outside))); diff != "" {
		t.Fatalf("link target written (-before +after):\n%s", diff)
	}
}

// skipState drops the lock, the backups and new directories from a fileState map.
func skipState(m map[string]string, before map[string]string) {
	for p := range m {
		if strings.Contains(p, string(filepath.Separator)+"backups") || strings.HasSuffix(p, "apply.lock") || before != nil && m[p] == "dir" && before[p] == "" {
			delete(m, p)
		}
	}
}

// TestFaultAtManifestWrite: a failure after the manifest's rename (its directory fsync) restores every client file
// and the earlier manifest, or removes the new one, so that no manifest describes restored files (§11.1 step 8).
func TestFaultAtManifestWrite(t *testing.T) {
	for _, earlier := range []bool{false, true} {
		t.Run(map[bool]string{false: "first apply", true: "re-apply"}[earlier], func(t *testing.T) {
			f := newFixture(t)
			if earlier {
				if _, err := Apply(context.Background(), f.options(), []InstallPlan{f.claudePlan(t, policy.ModeObserve, "2.1.327")}); err != nil {
					t.Fatalf("first Apply: %v", err)
				}
			}
			before := fileState(t, filepath.Dir(f.cfg))
			opt := f.options()
			var hits int
			opt.fault = func(s, path string) error {
				if s == stepManifest && path == f.manifestPath() {
					hits++
					return errInjected
				}
				return nil
			}
			if _, err := Apply(context.Background(), opt, []InstallPlan{f.claudePlan(t, policy.ModeEnforce, "2.1.327")}); !errors.Is(err, ErrRolledBack) {
				t.Fatalf("Apply error = %v, want ErrRolledBack", err)
			}
			if hits != 1 {
				t.Fatalf("fault hit %d times, want 1", hits)
			}
			after := fileState(t, filepath.Dir(f.cfg))
			skipState(after, before)
			skipState(before, nil)
			if diff := cmp.Diff(before, after); diff != "" {
				t.Fatalf("files or manifest not restored (-before +after):\n%s", diff)
			}
		})
	}
}

// TestValidateChecksOwnedMembers: the validation of §11.1 step 7.4 checks every Guard-owned member and array
// element against the value Guard wrote, not only the syntax.
func TestValidateChecksOwnedMembers(t *testing.T) {
	ctx := context.Background()
	m, err := MergeJSON(ctx, "settings.json", []byte(`{"a": 1}`), []Element{
		{Path: []string{"b"}, Value: []byte(`true`)},
		{Path: []string{"c"}, Value: []byte(`["x"]`), Append: true},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkOwned(ctx, m.Data, m.Owned); err != nil {
		t.Fatalf("the merge does not validate: %v", err)
	}
	for _, tc := range []struct{ name, data string }{
		{"member absent", `{"a": 1, "c": ["x"]}`},
		{"member changed", `{"a": 1, "b": false, "c": ["x"]}`},
		{"element absent", `{"a": 1, "b": true, "c": []}`},
		{"array is no array", `{"a": 1, "b": true, "c": "x"}`},
		{"not a JSON document", `{"a": 1, "b": true, "c": ["x"]`},
	} {
		if err := checkOwned(ctx, []byte(tc.data), m.Owned); err == nil {
			t.Errorf("%s: validated", tc.name)
		}
	}
}

// TestReadNoFollow: the original is read without following a link at the final component (§11.1 step 7.1).
func TestReadNoFollow(t *testing.T) {
	dir := t.TempDir()
	file, link := filepath.Join(dir, "settings.json"), filepath.Join(dir, "link.json")
	if err := os.WriteFile(file, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if data, _, err := readNoFollow(file); err != nil || string(data) != "{}\n" {
		t.Fatalf("regular file: %q, %v", data, err)
	}
	if _, _, err := readNoFollow(link); err == nil {
		t.Fatal("a link at the final component was followed")
	}
}

// TestRollbackFromBackup: rollback restores from the backup file, and from the original read at step 7.1 when the
// backup no longer holds it (§11.1 step 8).
func TestRollbackFromBackup(t *testing.T) {
	for _, damaged := range []bool{false, true} {
		f := newFixture(t)
		original := readFile(t, f.settings)
		opt := f.options()
		var restoredFrom []string
		opt.fault = func(s, path string) error {
			switch {
			case s == stepRestore:
				restoredFrom = append(restoredFrom, path)
			case s != stepValidate:
			case damaged:
				backups, _ := filepath.Glob(filepath.Join(f.home, "state", "backups", "*", "*.orig"))
				for _, b := range backups {
					_ = os.WriteFile(b, []byte("{}"), 0o600)
				}
				return errInjected
			default:
				return errInjected
			}
			return nil
		}
		if _, err := Apply(context.Background(), opt, []InstallPlan{f.claudePlan(t, policy.ModeEnforce, "2.1.327")}); !errors.Is(err, ErrRolledBack) {
			t.Fatalf("damaged %t: Apply error = %v, want ErrRolledBack", damaged, err)
		}
		if got := readFile(t, f.settings); string(got) != string(original) {
			t.Fatalf("damaged %t: settings not restored", damaged)
		}
		if want := map[bool]string{false: "backup", true: "memory"}[damaged]; len(restoredFrom) != 1 || restoredFrom[0] != want {
			t.Fatalf("damaged %t: restored from %v, want %s", damaged, restoredFrom, want)
		}
	}
}
