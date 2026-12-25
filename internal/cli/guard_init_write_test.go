// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/pkg/policy"
)

// fullDisk is a file write that stores half of the data and fails from the nth call on, as on a
// disk that fills up.
func fullDisk(nth int) func(*os.File, []byte) error {
	calls := 0
	return func(f *os.File, data []byte) error {
		if calls++; calls >= nth {
			_, _ = f.Write(data[:len(data)/2])
			return errors.Join(errors.New("no space left on device"), f.Close())
		}
		_, err := f.Write(data)
		return errors.Join(err, f.Close())
	}
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// TestGuardInitDiskFull: a write that fails part-way exits 3 and prints nothing on standard
// output; no partial policy, partial backup or temporary file stays, and with --force the old
// policy keeps its content.
func TestGuardInitDiskFull(t *testing.T) {
	old := []byte("version: 1\nname: mine\nmode: enforce\n")
	const backup = "policy.yaml.bak-20261128T101500Z"
	for _, tc := range []struct {
		name  string
		force bool
		nth   int // the first write that fails
		want  []string
	}{
		{"new policy", false, 1, nil},
		{"force, backup", true, 1, []string{"policy.yaml"}},
		{"force, policy", true, 2, []string{"policy.yaml", backup}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newInitFixture(t)
			path := f.target("user")
			if tc.force {
				if err := os.WriteFile(path, old, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			code, out, errs := f.run(t, cli.GuardInitOptions{
				Template: "strict", Scope: "user", Force: tc.force, Caller: person(""), Fill: fullDisk(tc.nth),
			})
			if code != cli.ExitInternal || out != "" || !strings.Contains(errs, path+" cannot be ") {
				t.Fatalf("exit %d, stdout %q, stderr %q; want exit 3 naming %s", code, out, errs, path)
			}
			if got := names(t, f.state); !slices.Equal(got, tc.want) {
				t.Fatalf("files %v, want %v", got, tc.want)
			}
			for _, name := range tc.want {
				if got, err := os.ReadFile(filepath.Join(f.state, name)); err != nil || !bytes.Equal(got, old) {
					t.Errorf("%s: %q, %v; want the old policy", name, got, err)
				}
			}
		})
	}
}

// TestGuardInitForceUnsafeOld: --force refuses with exit 3 to replace what it cannot back up
// whole: a file over the size limit, a directory, or when the backup name is taken.
func TestGuardInitForceUnsafeOld(t *testing.T) {
	for name, setup := range map[string]func(path string) error{
		"over 1 MiB": func(path string) error { return os.WriteFile(path, make([]byte, policy.MaxFileSize+1), 0o600) },
		"directory":  func(path string) error { return os.Mkdir(path, 0o700) },
		"backup name taken": func(path string) error {
			return errors.Join(os.WriteFile(path, []byte("version: 1\n"), 0o600),
				os.WriteFile(path+".bak-20261128T101500Z", []byte("earlier"), 0o600))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newInitFixture(t)
			path := f.target("user")
			if err := setup(path); err != nil {
				t.Fatal(err)
			}
			before, files := tree(t, f.state), names(t, f.state)
			code, out, errs := f.run(t, cli.GuardInitOptions{Template: "strict", Scope: "user", Force: true, Caller: person("")})
			if code != cli.ExitInternal || out != "" || !strings.Contains(errs, "cannot be backed up; nothing was written") {
				t.Fatalf("exit %d, stdout %q, stderr %q; want 3", code, out, errs)
			}
			after := tree(t, f.state)
			if len(after) != len(before) || !slices.Equal(names(t, f.state), files) {
				t.Fatalf("files changed: %v, want %v", names(t, f.state), files)
			}
			for p, sum := range before {
				if after[p] != sum {
					t.Errorf("%s changed", p)
				}
			}
		})
	}
}
