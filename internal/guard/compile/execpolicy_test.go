// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/pkg/policy"
)

// TestExecPolicyGeneratedRules runs the Codex parser over every generated rules
// file when codex is on PATH (B.14 row 1). Without codex the check must say so
// with ErrCodexAbsent and never report the rules as checked.
func TestExecPolicyGeneratedRules(t *testing.T) {
	_, lookErr := exec.LookPath("codex")
	for _, scope := range []string{"user", "project"} {
		c, o := codexFixture(t)
		o.Scope = scope
		// An N10 custom rule next to the N9 built-in rules.
		layer := &c.Layers[len(c.Layers)-1]
		layer.Rules = append(layer.Rules, policy.CompiledRule{ID: "user/no-merge", When: json.RawMessage(`{"kind":["shell"],"program":["gh"],"subcommand":["pr merge"]}`), Then: policy.CompiledThen{Decision: policy.DecisionBlocked}, Mode: policy.ModeEnforce, Reason: "Merges go through review."})
		p, err := compile.Codex(c, o)
		if err != nil {
			t.Fatal(err)
		}
		rules := file(t, p, "owned_file").Data
		if !bytes.Contains(rules, []byte(`pattern = ["gh", "pr", "merge"]`)) {
			t.Fatalf("%s: N10 rule missing:\n%s", scope, rules)
		}
		err = compile.ValidateRules(context.Background(), rules)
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
		budget       time.Duration
		exit         int // the exit status the error must carry; -1: the stand-in did not end by itself
	}{
		// Only the hanging stand-in gets a short budget: under load a shell may need longer than that to start.
		// PATH holds only the stand-in, so the script uses shell built-ins only.
		{"accepts", `[ "$1 $2 $3" = "execpolicy check --rules" ] && [ "$5 $6" = "-- true" ] && read -r line < "$4" && [ "${line%%(*}" = prefix_rule ]`, time.Minute, 0},
		{"refuses", `echo "parse error" >&2; exit 3`, time.Minute, 3},
		// A check that never ends is killed at the timeout and refused.
		{"hangs", `while :; do :; done`, 200 * time.Millisecond, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "codex"), []byte("#!/bin/sh\n"+tc.script+"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir)
			err := compile.ValidateRulesWithin(context.Background(), []byte("prefix_rule(pattern = [\"x\"], decision = \"forbidden\")\n"), tc.budget)
			if (err == nil) != (tc.exit == 0) || errors.Is(err, compile.ErrCodexAbsent) {
				t.Fatalf("got %v", err)
			}
			var exit *exec.ExitError
			if tc.exit > 0 && (!errors.As(err, &exit) || exit.ExitCode() != tc.exit) {
				t.Fatalf("got %v, want exit status %d of the stand-in", err, tc.exit)
			}
			if tc.exit < 0 && errors.As(err, &exit) && exit.Exited() {
				t.Fatalf("the stand-in ended by itself: %v", err)
			}
		})
	}
	t.Setenv("PATH", t.TempDir())
	if err := compile.ValidateRules(context.Background(), []byte("x")); !errors.Is(err, compile.ErrCodexAbsent) {
		t.Fatalf("absent codex: %v", err)
	}
}
