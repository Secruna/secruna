// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestDiffEmptyRanges(t *testing.T) {
	for _, tc := range []struct{ name, before, after, header string }{
		{"create", "", "one\n", "@@ -0,0 +1,1 @@"},
		{"delete", "one\n", "", "@@ -1,1 +0,0 @@"},
		{"replace", "one\n", "two\n", "@@ -1,1 +1,1 @@"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := unifiedDiff("settings.json", []byte(tc.before), []byte(tc.after), func(s string) string { return s })
			if !strings.Contains(got, tc.header+"\n") {
				t.Fatalf("diff lacks %q:\n%s", tc.header, got)
			}
		})
	}
}

func TestDiffCellBudget(t *testing.T) {
	lines := strings.Split(strings.Repeat("same\n", 2047)+"same", "\n")
	// 2048 squared fits, but the boundary row and column of the LCS do not.
	if got := editScript(lines, lines); len(got) != 2*len(lines) {
		t.Fatalf("expected bounded whole-file fallback, got %d edits", len(got))
	}
}

func TestBackupRetentionAfterRetry(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "rollback"}[fail], func(t *testing.T) {
			f := newFixture(t)
			p, created := f.twoFilePlan(t)
			opt := f.options()
			retried := false
			original := []byte("{\"model\":\"fixture\"}\n")
			opt.fault = func(step, path string) error {
				if step == stepRecheck && path == f.settings && !retried {
					retried = true
					return os.WriteFile(path, original, 0o600)
				}
				if fail && step == stepValidate && path == created {
					return errInjected
				}
				return nil
			}
			_, err := Apply(t.Context(), opt, []InstallPlan{p})
			if !retried || fail && !errors.Is(err, ErrRolledBack) || !fail && err != nil {
				t.Fatalf("retried=%t, err=%v", retried, err)
			}
			backups, err := filepath.Glob(filepath.Join(f.home, "state/backups/*/*.orig"))
			if err != nil {
				t.Fatal(err)
			}
			if len(backups) != 1 || string(readFile(t, backups[0])) != string(original) {
				t.Fatalf("want only the final original backup, got %v", backups)
			}
			if fail && string(readFile(t, f.settings)) != string(original) {
				t.Fatal("rollback lost the concurrent edit")
			}
		})
	}
}

func TestBackupRetentionPreservesManifestOriginal(t *testing.T) {
	f := newFixture(t)
	opt := f.options()
	p := f.claudePlan(t, "observe", "2.1.327")
	if _, err := Apply(t.Context(), opt, []InstallPlan{p}); err != nil {
		t.Fatal(err)
	}
	backups := filepath.Join(f.home, "state", "backups")
	before := fileState(t, backups)
	p = f.claudePlan(t, "enforce", "2.1.327")
	if _, err := Apply(t.Context(), opt, []InstallPlan{p}); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(before, fileState(t, backups)); diff != "" {
		t.Fatalf("reapply must retain only the first original (-before +after):\n%s", diff)
	}
}

func TestBackupPruningPreservesUnrelatedFiles(t *testing.T) {
	f := newFixture(t)
	p := f.claudePlan(t, "observe", "2.1.327")
	opt := f.options()
	if _, err := Apply(t.Context(), opt, []InstallPlan{p}); err != nil {
		t.Fatal(err)
	}
	m, err := loadManifest(f.manifestPath())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(f.home, "state/backups", m.Installs[0].InstallID)
	stale := filepath.Join(dir, "000000000000.orig")
	for _, path := range []string{stale, filepath.Join(dir, "notes.txt"), filepath.Join(dir, "not-a-hash.orig")} {
		if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	other := filepath.Join(f.home, "state/backups/other/111111111111.orig")
	mustMkdir(t, filepath.Dir(other))
	if err := os.WriteFile(other, []byte("other fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, filepath.Join("..", "other", filepath.Base(other)), filepath.Join(dir, "222222222222.orig"))
	before := fileState(t, filepath.Join(f.home, "state/backups"))
	delete(before, stale)
	if _, err := Apply(t.Context(), opt, []InstallPlan{p}); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(before, fileState(t, filepath.Join(f.home, "state/backups"))); diff != "" {
		t.Fatalf("cleanup changed unrelated files:\n%s", diff)
	}
}

func TestBackupPruningRefusesDirectoryLinks(t *testing.T) {
	for _, component := range []string{"backups", "backups/install"} {
		t.Run(component, func(t *testing.T) {
			state, outside := t.TempDir(), t.TempDir()
			target := filepath.Join(outside, "000000000000.orig")
			if err := os.WriteFile(target, []byte("fixture"), 0o600); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(state, component)
			mustMkdir(t, filepath.Dir(link))
			mustSymlink(t, outside, link)
			if err := pruneBackups(t.Context(), state, []string{"install"}, &Manifest{}); err == nil {
				t.Fatal("cleanup followed a directory link")
			}
			if string(readFile(t, target)) != "fixture" {
				t.Fatal("cleanup changed the link target")
			}
		})
	}
}
