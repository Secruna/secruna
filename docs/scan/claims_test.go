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

	"github.com/secruna/secruna/internal/scan/rules"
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
// of the repository passes, and it lists every marker of the v0.2 texts with a backing; that
// backing is a test that exists or a heading of an existing document, never a CI job alone.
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
		if _, v02 := v02Claims()[file]; !v02 {
			continue
		}
		listed[file] = append(listed[file], id)
		if err := v02Backing(backing); err != nil {
			t.Errorf("%s: %v", id, err)
		}
	}
	for file, want := range v02Claims() {
		if diff := cmp.Diff(want, listed[file]); diff != "" {
			t.Errorf("%s: claims listed with a backing differ (-want +got):\n%s", file, diff)
		}
	}
}

// v02Backing checks the backing of a v0.2 claim: a test that a _test.go file declares, or a
// heading of an existing document. A CI job backing is refused, because nothing in this repository
// records a passing run of it; an unknown kind is refused too.
func v02Backing(backing string) error {
	kind, ref, _ := strings.Cut(backing, ":")
	path, anchor, ok := strings.Cut(ref, "#")
	switch {
	case !ok || path == "" || anchor == "":
		return fmt.Errorf("backing %q names no file and anchor", backing)
	case kind == "test":
		if !testDeclared("../../"+path, anchor) {
			return fmt.Errorf("backing test %s does not exist", backing)
		}
	case kind == "doc":
		data, err := os.ReadFile("../../" + path)
		if err != nil || !slices.Contains(headingAnchors(string(data)), anchor) {
			return fmt.Errorf("backing document %s does not exist or has no such heading", backing)
		}
	default:
		return fmt.Errorf("backing %q is not a test or a document", backing)
	}
	return nil
}

// headingAnchors returns the GitHub-style anchors of the Markdown headings of a document.
func headingAnchors(doc string) []string {
	var out []string
	for _, line := range strings.Split(doc, "\n") {
		if !strings.HasPrefix(line, "#") {
			continue
		}
		var b strings.Builder
		for _, r := range strings.ToLower(strings.TrimSpace(strings.TrimLeft(line, "#"))) {
			switch {
			case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
				b.WriteRune(r)
			case r == ' ':
				b.WriteRune('-')
			}
		}
		out = append(out, b.String())
	}
	return out
}

// TestV02BackingKinds: a v0.2 claim is backed only by an existing test or document heading; a CI
// job, an unknown kind, a missing test or a missing heading is refused.
func TestV02BackingKinds(t *testing.T) {
	for backing, wantOK := range map[string]bool{
		"test:docs/scan#TestV02ClaimsBacked": true,
		"doc:docs/release-notes/scan-v0.2-performance.md#scan-v02-performance-simulated-organisation-mode": true,
		"job:ci / claims":                                     false,
		"test:docs/scan#TestNoSuchTest":                       false,
		"doc:docs/release-notes/scan-v0.2.md#no-such-heading": false,
		"doc:docs/release-notes/missing.md#scan":              false,
		"claim:docs/scan#TestV02ClaimsBacked":                 false,
		"test:docs/scan":                                      false,
	} {
		if err := v02Backing(backing); (err == nil) != wantOK {
			t.Errorf("v02Backing(%q) = %v, want ok %v", backing, err, wantOK)
		}
	}
}

// testDeclared reports whether a _test.go file of dir declares func name.
func testDeclared(dir, name string) bool {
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

// TestV02ReleaseNotesRuleCounts: the release notes state how many rules the binary runs and how
// many rules of the release scan-0.2 it does not run, as the embedded catalogue has them.
func TestV02ReleaseNotesRuleCounts(t *testing.T) {
	var c rules.Catalogue
	active, err := c.Rules()
	if err != nil {
		t.Fatal(err)
	}
	all, err := c.All()
	if err != nil {
		t.Fatal(err)
	}
	later := 0
	for _, r := range all {
		in, err := rules.InBuild(r.Release, rules.BuildRelease)
		if err != nil {
			t.Fatal(err)
		}
		if !in && r.Release == "scan-0.2" {
			later++
		}
	}
	data, err := os.ReadFile("../release-notes/scan-v0.2.md")
	if err != nil {
		t.Fatal(err)
	}
	notes := strings.Join(strings.Fields(string(data)), " ")
	for _, want := range []string{
		fmt.Sprintf("The binary runs the %d rules of the catalogue release `%s`", len(active), rules.BuildRelease),
		fmt.Sprintf("The %d rules of the release `scan-0.2`", later),
		fmt.Sprintf("the %d rules of `scan-0.2` are not active", later),
	} {
		if !strings.Contains(notes, want) {
			t.Errorf("the release notes lack %q", want)
		}
	}
}
