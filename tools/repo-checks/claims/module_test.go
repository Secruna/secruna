// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claims

import (
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// otherModule stands for a second repository that runs this check over its own
// register with -module.
const otherModule = "example.com/acme/control"

// otherTests is the manifest of that repository, listing the backing of goodRow.
const otherTests = "tests:\n  - package: " + otherModule + "/pkg/a\n    test: TestNoHost\n    requirements: [NFR-0.14]\n"

// TestModuleBacking: with -module, a test backing counts only when the
// manifest lists it under that module; a backing listed under another module
// is an unbacked claim, in both directions.
func TestModuleBacking(t *testing.T) {
	t.Parallel()

	const unbacked = "CLAIM003 docs/claims.md:7: CLM-acme-no-host backing is not in testdata/required-tests.yaml: test:pkg/a#TestNoHost"

	other := with(base(), "testdata/required-tests.yaml", otherTests)

	cases := []struct {
		name  string
		files map[string]string
		args  []string
		code  int
		want  string
	}{
		{"other module listed, -module set", other, []string{"-module", otherModule}, kit.ExitClean, "0 findings"},
		{"other module listed, default module", other, nil, kit.ExitViolation, unbacked},
		{"default module listed, -module set", base(), []string{"-module", otherModule}, kit.ExitViolation, unbacked},
		{"default module listed, explicit default", base(), []string{"-module", "github.com/secruna/secruna"}, kit.ExitClean, "0 findings"},
		{"prefix of the module only", with(base(), "testdata/required-tests.yaml", otherTests), []string{"-module", "example.com/acme"}, kit.ExitViolation, unbacked},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			code, stdout, stderr := check(t, tc.files, tc.args...)
			if code != tc.code || !strings.Contains(stdout+stderr, tc.want) {
				t.Fatalf("exit %d (want %d), output lacks %q:\n%s%s", code, tc.code, tc.want, stdout, stderr)
			}
		})
	}
}

// TestModuleFlagRefusesMalformedValues: a module that is empty, has a trailing
// slash or contains spaces cannot name a package, so the check cannot run.
func TestModuleFlagRefusesMalformedValues(t *testing.T) {
	t.Parallel()

	for _, module := range []string{"", "example.com/acme/", "example.com/a b", "/abs"} {
		if code, _, _ := check(t, base(), "-module", module); code != kit.ExitCannotRun {
			t.Errorf("-module %q: exit %d, want %d", module, code, kit.ExitCannotRun)
		}
	}
}

// TestIncludeLimitsScannedFiles: with -include, only files under one of the
// given prefixes are scanned for markers and forbidden words; without it every
// scanned set is read as before.
func TestIncludeLimitsScannedFiles(t *testing.T) {
	t.Parallel()

	const word = "Acme is " + "certified."

	files := with(base(), "docs/other/a.md", word+"\n")
	files["docs/control/a.md"] = "Plain text.\n"

	// Without -include the forbidden word in docs/other is found.
	if code, stdout, _ := check(t, files); code != kit.ExitViolation || !strings.Contains(stdout, "docs/other/a.md") {
		t.Fatalf("without -include: exit %d\n%s", code, stdout)
	}

	// With -include docs/control/ neither docs/other nor the README is read, so
	// the row's marker in README.md is missing.
	code, stdout, _ := check(t, files, "-include", "docs/control/")
	if code != kit.ExitViolation || strings.Contains(stdout, "docs/other/a.md") ||
		!strings.Contains(stdout, "CLM-acme-no-host has no marker in README.md") || !strings.Contains(stdout, "1 files scanned") {
		t.Fatalf("with -include docs/control/: exit %d\n%s", code, stdout)
	}

	// Two prefixes: the README is read again and the tree passes.
	if code, stdout, _ := check(t, files, "-include", "docs/control/", "-include", "README.md"); code != kit.ExitClean || !strings.Contains(stdout, "2 files scanned") {
		t.Fatalf("with two -include: exit %d\n%s", code, stdout)
	}

	// A prefix that leaves the repository cannot be checked.
	if code, _, _ := check(t, files, "-include", "../docs/"); code != kit.ExitCannotRun {
		t.Fatalf("-include ../docs/: exit %d, want %d", code, kit.ExitCannotRun)
	}
}

// TestIncludePrefixIsNormalisedAndMatchesWholeElements: a prefix is cleaned
// before matching, so "./docs/control/" and "docs/control" select the same
// files as "docs/control/"; it matches whole path elements, so "docs/control"
// does not select "docs/control-old/"; and a prefix that selects no scanned
// file stops the check instead of passing with nothing scanned.
func TestIncludePrefixIsNormalisedAndMatchesWholeElements(t *testing.T) {
	t.Parallel()

	const word = "Acme is " + "certified."

	files := with(base(), "docs/control/a.md", "Plain text.\n")
	files["docs/control-old/a.md"] = word + "\n"

	for _, prefix := range []string{"docs/control/", "./docs/control/", "docs/control", "docs//control/"} {
		code, stdout, stderr := check(t, files, "-include", prefix, "-include", "README.md")
		if code != kit.ExitClean || !strings.Contains(stdout, "2 files scanned") || strings.Contains(stdout, "control-old") {
			t.Errorf("-include %q: exit %d (want %d)\n%s%s", prefix, code, kit.ExitClean, stdout, stderr)
		}
	}

	for _, prefix := range []string{"docs/nothing/", "docs/control/a", ".", "./"} {
		code, stdout, stderr := check(t, files, "-include", prefix, "-include", "README.md")
		if code != kit.ExitCannotRun || strings.Contains(stdout, "0 findings") {
			t.Errorf("-include %q: exit %d (want %d)\n%s%s", prefix, code, kit.ExitCannotRun, stdout, stderr)
		}
	}
}
