// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"testing"

	"github.com/secruna/secruna/pkg/schema"
)

// TestResolveUnitsCancelled: a run interrupted while its PATH arguments are
// resolved is an internal error (3), not a usage error (2), for a git work
// tree and for a directory that is searched for work trees.
func TestResolveUnitsCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	for name, dir := range map[string]string{"work tree": uploadRepo(t), "directory": t.TempDir()} {
		var stderr bytes.Buffer
		if _, _, _, code := resolveUnits(ctx, &scanFlags{maxDepth: 3}, []string{dir}, &stderr); code != ExitInternal {
			t.Errorf("%s: exit code = %d, want %d; stderr:\n%s", name, code, ExitInternal, stderr.String())
		}
	}
}

// TestLateExit: a diagnostic that appears only when an output is written
// turns --strict into 2 when it is of class error or of an unknown class, and
// never lowers the code of the run (scan-engine §5.8).
func TestLateExit(t *testing.T) {
	for _, tc := range []struct {
		class      string
		exit, want int
		strict     bool
	}{
		{"error", ExitOK, ExitUsage, true},
		{"error", ExitFindings, ExitUsage, true},
		{"unheard-of", ExitOK, ExitUsage, true},
		{"warning", ExitFindings, ExitFindings, true},
		{"error", ExitFindings, ExitFindings, false},
	} {
		if got := lateExit(tc.exit, []schema.Diagnostic{{Code: "x", Class: tc.class}}, tc.strict); got != tc.want {
			t.Errorf("class %s, exit %d, strict %v: got %d, want %d", tc.class, tc.exit, tc.strict, got, tc.want)
		}
	}
}
