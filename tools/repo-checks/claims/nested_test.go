// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claims

import (
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// nestedModule stands for a repository checked out in the directory shared/
// below the root of the repository whose register is checked.
const nestedModule = "example.com/acme/shared"

// nestedRow is a claim backed by a test of the nested repository.
const nestedRow = "| CLM-acme-local | `acme` decides locally. | README.md | test:shared/pkg/b#TestLocal | test | S1 | active |\n"

// nestedTree is base() with nestedRow, its marker, its test and the nested
// repository's manifest listing that test under moduleOfManifest.
func nestedTree(moduleOfManifest string) map[string]string {
	files := base()
	files["docs/claims.md"] += nestedRow
	files["README.md"] += "`acme` decides locally. <!-- claim: CLM-acme-local -->\n"
	files["shared/pkg/b/b_test.go"] = "package b\n\nimport \"testing\"\n\nfunc TestLocal(t *testing.T) {}\n"
	files["shared/testdata/required-tests.yaml"] = "tests:\n  - package: " + moduleOfManifest + "/pkg/b\n    test: TestLocal\n    requirements: [NFR-0.14]\n"

	return files
}

// TestNestedBacking: with -nested shared=<module>, a test backing under shared/
// counts only when the nested repository's own manifest lists it under that
// module; the root manifest and the root module never back it.
func TestNestedBacking(t *testing.T) {
	t.Parallel()

	const unbacked = "CLM-acme-local backing is not in testdata/required-tests.yaml: test:shared/pkg/b#TestLocal"

	rootListed := nestedTree(nestedModule)
	delete(rootListed, "shared/testdata/required-tests.yaml")
	rootListed["testdata/required-tests.yaml"] += "  - package: github.com/secruna/secruna/shared/pkg/b\n    test: TestLocal\n    requirements: [NFR-0.14]\n"

	cases := []struct {
		name  string
		files map[string]string
		args  []string
		code  int
		want  string
	}{
		{"nested manifest, -nested set", nestedTree(nestedModule), []string{"-nested", "shared=" + nestedModule}, kit.ExitClean, "0 findings"},
		{"nested manifest, trailing slash", nestedTree(nestedModule), []string{"-nested", "shared/=" + nestedModule}, kit.ExitClean, "0 findings"},
		{"nested manifest, no -nested", nestedTree(nestedModule), nil, kit.ExitViolation, unbacked},
		{"nested manifest, wrong module", nestedTree("example.com/acme/other"), []string{"-nested", "shared=" + nestedModule}, kit.ExitViolation, unbacked},
		{"root manifest only, -nested set", rootListed, []string{"-nested", "shared=" + nestedModule}, kit.ExitViolation, unbacked},
		{"other directory nested", nestedTree(nestedModule), []string{"-nested", "share=" + nestedModule}, kit.ExitViolation, unbacked},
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

// TestNestedFlagRefusesMalformedValues: a value without "=", with an empty or
// escaping directory, or with an invalid module cannot be checked.
func TestNestedFlagRefusesMalformedValues(t *testing.T) {
	t.Parallel()

	for _, value := range []string{"shared", "=" + nestedModule, "../shared=" + nestedModule, "/shared=" + nestedModule, ".=" + nestedModule, "shared=", "shared=a b"} {
		if code, _, _ := check(t, nestedTree(nestedModule), "-nested", value); code != kit.ExitCannotRun {
			t.Errorf("-nested %q: exit %d, want %d", value, code, kit.ExitCannotRun)
		}
	}
}
