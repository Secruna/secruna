// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || linux

package scandocs

import (
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// v02Claims are the claim markers of the Scan v0.2 texts, in text order. Adding or dropping a
// marker changes this list on purpose.
func v02Claims() map[string][]string {
	return map[string][]string{
		"docs/scan/reports.md":            {"CLM-scan-compare-exit", "CLM-report-merge-refusal", "CLM-report-pdf-no-typst"},
		"docs/scan/custom-rules.md":       {"CLM-rules-test-exit", "CLM-scan-custom-rule-invalid"},
		"docs/scan/feed.md":               {"CLM-feed-invalid-never-active", "CLM-secruna-feed-update-hosts"},
		"docs/release-notes/scan-v0.2.md": {"CLM-scan-compare-exit", "CLM-report-pdf-no-typst", "CLM-windows-scan-gate", "CLM-scan-org-bench-simulated"},
	}
}

// TestV02ClaimsBacked is the structure test of the Scan v0.2 claims (NFR-0.14): the claims check
// of the repository passes, and it lists every marker of the v0.2 texts with a backing; a test
// backing names a test that exists.
func TestV02ClaimsBacked(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "tools/go", "run", "./tools/repo-checks", "claims")
	cmd.Dir = "../.."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("repo-checks claims: %v\n%s", err, out)
	}
	listed := map[string][]string{}
	for _, line := range strings.Split(string(out), "\n") {
		var id, where, backing string
		if n, _ := fmt.Sscanf(line, "claim %s %s backed by %s", &id, &where, &backing); n != 3 {
			continue
		}
		file, _, _ := strings.Cut(where, ":")
		listed[file] = append(listed[file], id)
		if dir, name, ok := strings.Cut(strings.TrimPrefix(backing, "test:"), "#"); ok && strings.HasPrefix(backing, "test:") {
			if !testDeclared(t, "../../"+dir, name) {
				t.Errorf("%s: backing test %s does not exist", id, backing)
			}
		}
	}
	for file, want := range v02Claims() {
		if diff := cmp.Diff(want, listed[file]); diff != "" {
			t.Errorf("%s: claims listed with a backing differ (-want +got):\n%s", file, diff)
		}
	}
}

// testDeclared reports whether a _test.go file of dir declares func name.
func testDeclared(t *testing.T, dir, name string) bool {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(entries, func(e os.DirEntry) bool {
		if !strings.HasSuffix(e.Name(), "_test.go") {
			return false
		}
		src, err := os.ReadFile(dir + "/" + e.Name())
		return err == nil && strings.Contains(string(src), "\nfunc "+name+"(")
	})
}

// TestV02ReleaseNotes: the Scan v0.2 release notes state the simulated bench-org-300 figure with
// its evidence document, which holds the same figures; they state the real-organisation figures
// as pending with the evidence file they wait for; and they list the features that the binary
// does not offer yet (NFR-2.1, NFR-0.14).
func TestV02ReleaseNotes(t *testing.T) {
	read := func(name string) string {
		data, err := os.ReadFile("../../" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	notes, perf := read("docs/release-notes/scan-v0.2.md"), read("docs/release-notes/scan-v0.2-performance.md")
	figures := []string{"bench-org-300", "4m30.75s", "300 repositories", "1005 requests", "15 minutes"}
	for _, want := range append(slices.Clone(figures), "scan-v0.2-performance.md", "Pending", "docs/claims-evidence/org-mode-",
		"Organisation mode", "MCP introspection", "`secruna.lock`", "`--emit-policy`") {
		if !strings.Contains(notes, want) {
			t.Errorf("the release notes lack %q", want)
		}
	}
	for _, want := range append(figures, "BenchmarkOrg300", "# Scan v0.2 performance: simulated organisation mode") {
		if !strings.Contains(perf, want) {
			t.Errorf("the performance evidence lacks %q", want)
		}
	}
}
