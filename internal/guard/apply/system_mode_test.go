// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package apply

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestSystemReapplyRepairsFileMode(t *testing.T) {
	for _, mode := range []fs.FileMode{0o600, 0o666} {
		for _, fail := range []bool{false, true} {
			t.Run(fmt.Sprintf("%04o/rollback=%t", mode, fail), func(t *testing.T) {
				s := newSysFixture(t)
				sys, opt := s.options(t, 0, nil)
				plan := s.systemPlan(t)
				if _, err := System(t.Context(), sys, opt, []InstallPlan{plan}); err != nil {
					t.Fatal(err)
				}
				path := plan.Files[0].Path
				if err := os.Chmod(path, mode); err != nil {
					t.Fatal(err)
				}
				before := fileState(t, s.root)
				opt.DryRun = true
				res, err := System(t.Context(), sys, opt, []InstallPlan{plan})
				if err != nil {
					t.Fatal(err)
				}
				if diff := cmp.Diff(before, fileState(t, s.root)); diff != "" {
					t.Fatalf("dry run changed files: %s", diff)
				}
				if !strings.Contains(res.Output, fmt.Sprintf("old mode 100%03o\nnew mode 100644\n", mode)) {
					t.Errorf("dry run omitted mode correction: %s", res.Output)
				}
				opt.DryRun = false
				if fail {
					opt.fault = func(step, _ string) error {
						if step == stepValidate {
							return errInjected
						}
						return nil
					}
				}
				res, err = System(t.Context(), sys, opt, []InstallPlan{plan})
				if fail {
					if !errors.Is(err, ErrRolledBack) {
						t.Fatalf("expected rollback, got %v", err)
					}
					after := fileState(t, s.root)
					for path, original := range before {
						if diff := cmp.Diff(original, after[path]); diff != "" {
							t.Errorf("rollback changed %s: %s", path, diff)
						}
					}
					return
				}
				if err != nil || res.Changed != 1 {
					t.Fatalf("mode correction: changed=%d, error=%v", res.Changed, err)
				}
				info, err := os.Stat(path)
				if err != nil || info.Mode().Perm() != 0o644 {
					t.Fatalf("system file mode: %v, %v", info, err)
				}
				stable := fileState(t, plan.Files[0].Root)
				res, err = System(t.Context(), sys, opt, []InstallPlan{plan})
				if err != nil || res.Changed != 0 {
					t.Fatalf("idempotent reapply: changed=%d, error=%v", res.Changed, err)
				}
				if diff := cmp.Diff(stable, fileState(t, plan.Files[0].Root)); diff != "" {
					t.Fatalf("idempotent reapply changed client files: %s", diff)
				}
			})
		}
	}
}
