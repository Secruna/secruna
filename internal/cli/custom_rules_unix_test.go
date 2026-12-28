// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package cli_test

import (
	"maps"
	"strings"
	"testing"
)

// TestRulesTestCommandEscapedName: a case directory that no rule lists is
// named with its control characters escaped. Windows refuses such a
// directory name, so the case is built for Unix only.
func TestRulesTestCommandEscapedName(t *testing.T) {
	bin := buildBinary(t)
	files := maps.Clone(rulesTestPassingSuite())
	files["ACME-001.tests/x\x1b[31m/expected.json"] = `[]`
	_, repo := customRepo(t, files)
	got := runWithTemp(t, bin, repo, "rules", "test", ".secruna/rules")
	if got.code != 1 {
		t.Fatalf("exit code = %d, want 1; stdout:\n%s\nstderr:\n%s", got.code, got.stdout, got.stderr)
	}
	if want := `FAIL ACME-001/x\x1b[31m: the case directory is not listed`; !strings.Contains(got.stdout, want) {
		t.Errorf("stdout %q, want %q", got.stdout, want)
	}
}
