// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/secruna/secruna/internal/guard/compile"
)

// TestExecPolicyGeneratedRules runs the Codex parser over every generated rules
// file when codex is on PATH (B.14 row 1). Without codex the check must say so
// with ErrCodexAbsent and never report the rules as checked.
func TestExecPolicyGeneratedRules(t *testing.T) {
	_, lookErr := exec.LookPath("codex")
	for _, scope := range []string{"user", "project"} {
		c, o := codexFixture(t)
		o.Scope = scope
		p, err := compile.Codex(c, o)
		if err != nil {
			t.Fatal(err)
		}
		err = compile.ValidateRules(context.Background(), file(t, p, "owned_file").Data)
		switch {
		case lookErr != nil && !errors.Is(err, compile.ErrCodexAbsent):
			t.Fatalf("%s: codex absent, want ErrCodexAbsent, got %v", scope, err)
		case lookErr != nil:
			t.Logf("%s: codex is not on PATH; the Codex parser did not run", scope)
		case err != nil:
			t.Fatalf("%s: codex execpolicy check refused the generated rules: %v", scope, err)
		}
	}
}

// TestExecPolicyFakeCodex checks the invocation and the fail-closed outcomes
// with a stand-in codex on PATH.
func TestExecPolicyFakeCodex(t *testing.T) {
	if runtime.GOOS == "windows" {
		return // the stand-in is a POSIX shell script; the real-codex test above covers Windows
	}
	for _, tc := range []struct {
		name, script string
		ok           bool
	}{
		// PATH holds only the stand-in, so the script uses shell built-ins only.
		{"accepts", `[ "$1 $2 $3" = "execpolicy check --rules" ] && [ "$5 $6" = "-- true" ] && read -r line < "$4" && [ "${line%%(*}" = prefix_rule ]`, true},
		{"refuses", `echo "parse error" >&2; exit 1`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "codex"), []byte("#!/bin/sh\n"+tc.script+"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir)
			err := compile.ValidateRules(context.Background(), []byte("prefix_rule(pattern = [\"x\"], decision = \"forbidden\")\n"))
			if (err == nil) != tc.ok {
				t.Fatalf("got %v", err)
			}
		})
	}
	t.Setenv("PATH", t.TempDir())
	if err := compile.ValidateRules(context.Background(), []byte("x")); !errors.Is(err, compile.ErrCodexAbsent) {
		t.Fatalf("absent codex: %v", err)
	}
}
