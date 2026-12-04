// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/discover"
	scanrules "github.com/secruna/secruna/internal/scan/rules"
	builtin "github.com/secruna/secruna/rules"
)

// repoRoot is the repository root seen from this package.
const repoRoot = "../../.."

func realInput(t *testing.T) input {
	t.Helper()

	limits, err := os.ReadFile(filepath.Join(repoRoot, limitsSrc))
	if err != nil {
		t.Fatal(err)
	}

	return input{
		Rules:    builtin.Files,
		Fixtures: os.DirFS(filepath.Join(repoRoot, "rules")),
		Limits:   limits,
		Rows:     discover.Table(),
	}
}

func mustGenerate(t *testing.T, in input) map[string][]byte {
	t.Helper()

	out, err := generate(in)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}

	return out
}

func embeddedIDs(t *testing.T) []string {
	t.Helper()

	names, err := fs.Glob(builtin.Files, "SCN-*.yaml")
	if err != nil || len(names) == 0 {
		t.Fatalf("no embedded rules: %v", err)
	}

	ids := make([]string, 0, len(names))
	for _, n := range names {
		ids = append(ids, strings.TrimSuffix(n, ".yaml"))
	}

	return ids
}

// TestPagePerRule (NFR-1.6): one page per embedded rule, the index and the
// limits page, and nothing else.
func TestPagePerRule(t *testing.T) {
	t.Parallel()

	out := mustGenerate(t, realInput(t))

	want := []string{indexPage, limitsPage}
	for _, id := range embeddedIDs(t) {
		want = append(want, path.Join(rulesDir, id+".md"))
	}

	slices.Sort(want)

	got := make([]string, 0, len(out))
	for k := range out {
		got = append(got, k)
	}

	slices.Sort(got)

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("generated files (-want +got):\n%s", diff)
	}

	index := string(out[indexPage])
	for _, id := range embeddedIDs(t) {
		if !strings.Contains(index, "["+id+"]("+id+".md)") {
			t.Errorf("index lacks a row linking %s", id)
		}
	}
}

// TestDeterministic: two runs give the same bytes.
func TestDeterministic(t *testing.T) {
	t.Parallel()

	a, b := mustGenerate(t, realInput(t)), mustGenerate(t, realInput(t))
	if diff := cmp.Diff(a, b); diff != "" {
		t.Errorf("two runs differ:\n%s", diff)
	}
}

// TestCommittedPagesCurrent (rule R10): the committed pages equal the
// generator's output, so that a page edited by hand fails the unit gate as
// well as the generated-files gate. No stale rule page is left behind.
func TestCommittedPagesCurrent(t *testing.T) {
	t.Parallel()

	out := mustGenerate(t, realInput(t))

	for name, want := range out {
		got, err := os.ReadFile(filepath.Join(repoRoot, name))
		if err != nil {
			t.Errorf("%s: %v (run make gen-docs)", name, err)

			continue
		}

		if string(got) != string(want) {
			t.Errorf("%s differs from the generator's output; it is generated and never edited by hand (run make gen-docs)", name)
		}
	}

	pages, err := filepath.Glob(filepath.Join(repoRoot, rulesDir, "*.md"))
	if err != nil {
		t.Fatal(err)
	}

	for _, p := range pages {
		rel := path.Join(rulesDir, filepath.Base(p))
		if _, ok := out[rel]; !ok {
			t.Errorf("%s is not generated from any rule (run make gen-docs)", rel)
		}
	}
}

var (
	mdLink   = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	autoLink = regexp.MustCompile(`<(https?://[^>\s]+)>`)
	bareURL  = regexp.MustCompile(`https?://[^\s)>\]]+`)
)

// links returns the absolute URLs of a page outside fenced code blocks:
// Markdown link targets, autolinks and bare URLs.
func links(page string) []string {
	var out []string

	fenced := false

	for _, line := range strings.Split(page, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			fenced = !fenced

			continue
		}

		if fenced {
			continue
		}

		for _, m := range mdLink.FindAllStringSubmatch(line, -1) {
			if strings.Contains(m[1], "://") {
				out = append(out, m[1])
			}
		}

		for _, m := range autoLink.FindAllStringSubmatch(line, -1) {
			out = append(out, m[1])
		}

		out = append(out, bareURL.FindAllString(line, -1)...)
	}

	return out
}

// TestLinksOnlyToReferences: every absolute URL of a rule page
// is a reference of its rule file, and every reference is linked.
func TestLinksOnlyToReferences(t *testing.T) {
	t.Parallel()

	out := mustGenerate(t, realInput(t))

	for _, id := range embeddedIDs(t) {
		data, err := fs.ReadFile(builtin.Files, id+".yaml")
		if err != nil {
			t.Fatal(err)
		}

		r, err := scanrules.Parse(data)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}

		refs := make([]string, 0, len(r.References))
		for _, ref := range r.References {
			refs = append(refs, ref.URL)
		}

		page := string(out[path.Join(rulesDir, id+".md")])
		for _, u := range links(page) {
			if !slices.Contains(refs, u) {
				t.Errorf("%s links to %s, which is not a reference of its rule file", id, u)
			}
		}

		for _, u := range refs {
			if !strings.Contains(page, "]("+u+")") {
				t.Errorf("%s does not link its reference %s", id, u)
			}
		}
	}
}

// TestLinksDetectsForeignURL: the link check of the test above sees a URL
// outside the references and ignores one inside a code fence.
func TestLinksDetectsForeignURL(t *testing.T) {
	t.Parallel()

	got := links("see [x](https://a.example.com/) and https://b.example.com\n```\nhttps://c.example.com\n```\n")
	if diff := cmp.Diff([]string{"https://a.example.com/", "https://a.example.com/", "https://b.example.com"}, got); diff != "" {
		t.Errorf("links (-want +got):\n%s", diff)
	}
}

// fixtureInput is one embedded rule with synthetic fixtures.
func fixtureInput(t *testing.T, fixtures fstest.MapFS) input {
	t.Helper()

	data, err := fs.ReadFile(builtin.Files, "SCN-504.yaml")
	if err != nil {
		t.Fatal(err)
	}

	return input{
		Rules:    fstest.MapFS{"SCN-504.yaml": {Data: data}},
		Fixtures: fixtures,
		Limits:   []byte("- Limit one.\n- Limit two.\n"),
		Rows: []discover.Row{
			{Client: "claude-code", Base: discover.BaseClaude, Path: discover.PerOS{Darwin: "plugins/", Linux: "plugins/", Windows: "plugins/"}, NotRead: "Scan v0.2"},
			{Client: "claude-code", Base: discover.BaseRepo, Path: discover.PerOS{Linux: ".mcp.json"}},
		},
	}
}

// TestExampleFromFirstTruePositive: the example finding is the first
// finding of the first true-positive case in the order of tests[].
func TestExampleFromFirstTruePositive(t *testing.T) {
	t.Parallel()

	in := fixtureInput(t, fstest.MapFS{
		"SCN-504.tests/tp-1-private/expected.json": {Data: []byte(`[{"rule_id":"SCN-504","marker":"first-case"},{"marker":"second-finding"}]`)},
		"SCN-504.tests/tp-2-public/expected.json":  {Data: []byte(`[{"rule_id":"SCN-504","marker":"later-case"}]`)},
	})

	page := string(mustGenerate(t, in)[path.Join(rulesDir, "SCN-504.md")])

	for _, want := range []string{"## Example finding", "rules/SCN-504.tests/tp-1-private/expected.json", `"marker": "first-case"`} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q:\n%s", want, page)
		}
	}

	for _, notWant := range []string{"second-finding", "later-case"} {
		if strings.Contains(page, notWant) {
			t.Errorf("page holds %q, which is not the first finding of the first case", notWant)
		}
	}
}

// TestMissingFixtureFails (fail closed): a true-positive case without a
// readable expected.json, or with no finding, is an error, never a page
// without an example.
func TestMissingFixtureFails(t *testing.T) {
	t.Parallel()

	for name, fx := range map[string]fstest.MapFS{
		"absent":   {},
		"empty":    {"SCN-504.tests/tp-1-private/expected.json": {Data: []byte(`[]`)}},
		"not json": {"SCN-504.tests/tp-1-private/expected.json": {Data: []byte(`{`)}},
	} {
		if _, err := generate(fixtureInput(t, fx)); err == nil {
			t.Errorf("%s: generate succeeded", name)
		}
	}
}

// TestLimitsPage: the limits text verbatim, the ASI categories with no rule
// and the discovery rows marked not read.
func TestLimitsPage(t *testing.T) {
	t.Parallel()

	in := fixtureInput(t, fstest.MapFS{
		"SCN-504.tests/tp-1-private/expected.json": {Data: []byte(`[{"rule_id":"SCN-504"}]`)},
	})

	page := string(mustGenerate(t, in)[limitsPage])

	if !strings.Contains(page, "## Limits of this scan\n\n<!-- claims:quote -->\n- Limit one.\n- Limit two.\n\n") {
		t.Errorf("limits text not verbatim:\n%s", page)
	}

	r, err := scanrules.Parse(in.Rules.(fstest.MapFS)["SCN-504.yaml"].Data)
	if err != nil {
		t.Fatal(err)
	}

	for i := 1; i <= 10; i++ {
		id := fmt.Sprintf("ASI%02d", i)
		listed := strings.Contains(page, "- "+id+"\n")

		if slices.Contains(r.ASI, id) == listed {
			t.Errorf("%s: listed as not assessed = %v, rule maps to it = %v", id, listed, slices.Contains(r.ASI, id))
		}
	}

	if !strings.Contains(page, "| claude-code | `$CLAUDE/plugins/` | Scan v0.2 |") {
		t.Errorf("not-read row missing:\n%s", page)
	}

	if strings.Contains(page, ".mcp.json") {
		t.Errorf("a read row is listed as not read:\n%s", page)
	}
}

// TestWriteRemovesStalePages: writing the output removes a rule page that no
// rule produces any more and leaves other files alone.
func TestWriteRemovesStalePages(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	dir := filepath.Join(root, rulesDir)

	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}

	for _, n := range []string{"SCN-999.md", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	out := map[string][]byte{path.Join(rulesDir, "SCN-101.md"): []byte("page\n"), limitsPage: []byte("limits\n")}
	if err := write(root, out); err != nil {
		t.Fatalf("write: %v", err)
	}

	for name, want := range map[string]bool{"SCN-999.md": false, "notes.txt": true, "SCN-101.md": true} {
		if _, err := os.Stat(filepath.Join(dir, name)); (err == nil) != want {
			t.Errorf("%s exists = %v, want %v", name, err == nil, want)
		}
	}

	if got, err := os.ReadFile(filepath.Join(root, limitsPage)); err != nil || string(got) != "limits\n" {
		t.Errorf("limits page = %q, %v", got, err)
	}
}
