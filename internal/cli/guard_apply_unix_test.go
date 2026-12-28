// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package cli_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/guard/doctor"
)

// TestGuardApplyPrecompilesPolicy: §11.1 step 9. An apply compiles the effective policy of the working directory's
// repository into the cache that the hook reads, so guard doctor's policy check passes at once; a second apply
// leaves the cache as it is, and a dry run creates none.
func TestGuardApplyPrecompilesPolicy(t *testing.T) {
	dir, _ := guardHome(t, "observe", "2.1.327")
	home, repo := filepath.Join(dir, "home", ".secruna"), filepath.Join(dir, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(repo)
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	compiled := filepath.Join(home, "state", "compiled")
	if code, _, errs := guardApply(t, "--client", "claude-code", "--dry-run"); code != cli.ExitOK {
		t.Fatalf("dry run: exit %d; stderr:\n%s", code, errs)
	}
	if _, err := os.Stat(compiled); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a dry run created the policy cache: %v", err)
	}
	if code, _, errs := guardApply(t, "--client", "claude-code"); code != cli.ExitOK {
		t.Fatalf("exit %d; stderr:\n%s", code, errs)
	}
	if res := cli.DoctorPolicy(t.Context(), home, "0.1.0", cwd); res.Status != doctor.StatusOK {
		t.Fatalf("policy check after apply: %+v", res)
	}
	before := tree(t, compiled)
	if code, _, errs := guardApply(t, "--client", "claude-code"); code != cli.ExitOK {
		t.Fatalf("second apply: exit %d; stderr:\n%s", code, errs)
	}
	if diff := cmp.Diff(before, tree(t, compiled)); diff != "" {
		t.Fatalf("the second apply changed the cache (-first +second):\n%s", diff)
	}
}

// TestGuardApplyPrecompileFailureWarns: a policy cache that cannot be written does not undo the apply; the output
// says so, and the hook compiles the policy itself.
func TestGuardApplyPrecompileFailureWarns(t *testing.T) {
	dir, _ := guardHome(t, "observe", "2.1.327")
	state := filepath.Join(dir, "home", ".secruna", "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "compiled"), nil, 0o600); err != nil { // a file, not a directory
		t.Fatal(err)
	}
	code, out, errs := guardApply(t, "--client", "claude-code")
	if code != cli.ExitOK || !strings.Contains(out, "warning: the policy could not be compiled into the cache") {
		t.Fatalf("exit %d, stdout:\n%s\nstderr:\n%s", code, out, errs)
	}
	if _, err := os.Stat(filepath.Join(state, "applied.json")); err != nil {
		t.Fatalf("no manifest: %v", err)
	}
}
