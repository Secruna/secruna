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
	if _, err := Apply(context.Background(), f.options(), []InstallPlan{f.claudePlan(t, policy.ModeObserve, "")}); err != nil {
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
	_, err := Apply(context.Background(), opt, []InstallPlan{f.claudePlan(t, policy.ModeObserve, "")})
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
	_, err := Apply(context.Background(), f.options(), []InstallPlan{f.claudePlan(t, policy.ModeObserve, "")})
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("Apply error = %v, want a symbolic-link refusal", err)
	}
	if diff := cmp.Diff(string(original), string(readFile(t, outside))); diff != "" {
		t.Fatalf("link target written (-before +after):\n%s", diff)
	}
}
