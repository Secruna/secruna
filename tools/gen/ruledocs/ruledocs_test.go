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
	"github.com/secruna/secruna/tools/repo-checks/claims"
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
	mdLink   = regexp.MustCompile(`(?:^|[^\\])\]\(([^)\s]+)\)`)
	autoLink = regexp.MustCompile(`<(https?://[^>\s]+)>`)
	bareURL  = regexp.MustCompile(`https?://[^\s)>\]]+`)
	wwwLink  = regexp.MustCompile(`(?i)(?:^|[\s*_~(])(www\.[^\s<]*)`)
)

// links returns the absolute URLs of a page outside fenced code blocks:
// Markdown link targets, autolinks, bare URLs and the www. autolinks of
// GitHub Flavored Markdown. An escaped "\]" or "www\." is not a link.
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

		for _, m := range wwwLink.FindAllStringSubmatch(line, -1) {
			out = append(out, m[1])
		}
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

	got := links("see [x](https://a.example.com/) and https://b.example.com and www.d.example.com and www\\.e.example.com and \\[y\\](https\\://f.example.com)\n```\nhttps://c.example.com\n```\n")
	if diff := cmp.Diff([]string{"https://a.example.com/", "https://a.example.com/", "https://b.example.com", "www.d.example.com"}, got); diff != "" {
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
			{Client: "cursor", Base: discover.BaseHome, Path: discover.PerOS{Linux: "state.db"}, NotAssessed: discover.ReasonUnsupportedInMode},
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

	if !strings.Contains(page, "| cursor | Linux `~/state.db` | "+cell(discover.ReasonUnsupportedInMode)+" |") {
		t.Errorf("a row marked not assessed without a not-read reason is missing:\n%s", page)
	}
}

// editedInput is fixtureInput with the rule file of SCN-504 rewritten.
func editedInput(t *testing.T, edit func(string) string) input {
	t.Helper()

	in := fixtureInput(t, fstest.MapFS{
		"SCN-504.tests/tp-1-private/expected.json": {Data: []byte(`[{"rule_id":"SCN-504"}]`)},
	})
	rules := in.Rules.(fstest.MapFS)
	rules["SCN-504.yaml"] = &fstest.MapFile{Data: []byte(edit(string(rules["SCN-504.yaml"].Data)))}

	return in
}

// notAssessedASI returns the ASI ids listed on a limits page.
func notAssessedASI(page string) []string {
	_, rest, _ := strings.Cut(page, "## OWASP ASI categories not assessed\n")
	rest, _, _ = strings.Cut(rest, "\n## ")

	var ids []string

	for _, line := range strings.Split(rest, "\n") {
		if id, ok := strings.CutPrefix(line, "- "); ok {
			ids = append(ids, id)
		}
	}

	return ids
}

// TestLimitsASIFollowsReportSelection: the page lists the ASI categories
// that a report of the default selection lists as having no rule. A rule
// that the default run leaves out (experimental, or of a later release)
// does not count as covering its categories.
func TestLimitsASIFollowsReportSelection(t *testing.T) {
	t.Parallel()

	all := []string{"ASI01", "ASI02", "ASI03", "ASI04", "ASI05", "ASI06", "ASI07", "ASI08", "ASI09", "ASI10"}

	for name, tc := range map[string]struct {
		edit func(string) string
		want []string
	}{
		"stable":       {func(s string) string { return s }, slices.DeleteFunc(slices.Clone(all), func(id string) bool { return id == "ASI04" })},
		"experimental": {func(s string) string { return s + "status: experimental\n" }, all},
		"later release": {func(s string) string {
			return strings.Replace(s, "release: scan-0.1\n", "release: guard-0.1\n", 1)
		}, all},
	} {
		page := string(mustGenerate(t, editedInput(t, tc.edit))[limitsPage])
		if diff := cmp.Diff(tc.want, notAssessedASI(page)); diff != "" {
			t.Errorf("%s: ASI not assessed (-want +got):\n%s", name, diff)
		}
	}
}

// TestEscapeRuleText: rule text reaches a page as the plain text of the rule
// file. Markdown punctuation, line-start markers, URLs and www. names are
// escaped, so they render as written and never as emphasis, code, a heading,
// a list or a link.
func TestEscapeRuleText(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		"sandbox_mode":                     `sandbox\_mode`,
		"chat.agent.sandbox.*":             `chat.agent.sandbox.\*`,
		"use `x` & <y>":                    "use \\`x\\` \\& \\<y\\>",
		`a\b`:                              `a\\b`,
		"~strike~":                         `\~strike\~`,
		"# h\n- a\n  + b\n1. c\n2) d\n= e": "\\# h\n\\- a\n  \\+ b\n1\\. c\n2\\) d\n\\= e",
		"[x](https://evil.example/)":       `\[x\](https\://evil.example/)`,
		"see WWW.evil.example":             `see WWW\.evil.example`,
		"_www.evil.example_":               `\_www\.evil.example\_`,
		"no-op 3.5 - a":                    "no-op 3.5 - a",
	} {
		if got := esc(in); got != want {
			t.Errorf("esc(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestRuleTextRendersNoLink (criterion 4): a URL or a www. name in the
// rule text is not a link; only the references are.
func TestRuleTextRendersNoLink(t *testing.T) {
	t.Parallel()

	in := editedInput(t, func(s string) string {
		return strings.Replace(s, `rationale: "Unencrypted connections expose traffic to the network."`,
			`rationale: "See www.evil.example, _www.evil.example_, [x](https://evil.example/a) and https://evil.example/b or <https://evil.example/c>."`, 1)
	})
	page := string(mustGenerate(t, in)[path.Join(rulesDir, "SCN-504.md")])

	if !strings.Contains(page, "evil") {
		t.Fatal("the edited rationale is not on the page")
	}

	for _, u := range links(page) {
		if u != "https://modelcontextprotocol.io/" {
			t.Errorf("the page links to %s, which is not a reference", u)
		}
	}
}

// TestReferenceURLRefused (fail closed): a reference URL that would end or
// break its Markdown link is an error, never a page.
func TestReferenceURLRefused(t *testing.T) {
	t.Parallel()

	for _, u := range []string{"https://a.example/x)y", "https://a.example/(x", "https://a.example/<x>", `https://a.example/\\x`, "https://a.example/[x]"} {
		in := editedInput(t, func(s string) string { return strings.Replace(s, "https://modelcontextprotocol.io/", u, 1) })
		if _, err := generate(in); err == nil {
			t.Errorf("%s: generate succeeded", u)
		}
	}
}

// claimWords is the forbidden-word list of the claims check.
func claimWords(t *testing.T) []string {
	t.Helper()

	data, err := os.ReadFile(filepath.Join(repoRoot, "tools/repo-checks/claims/wordlist.txt"))
	if err != nil {
		t.Fatal(err)
	}

	var words []string

	for _, line := range strings.Split(string(data), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			words = append(words, line)
		}
	}

	if len(words) == 0 {
		t.Fatal("the forbidden-word list is empty")
	}

	return words
}

var escaped = regexp.MustCompile("\\\\([!-/:-@\\[-`{-~])")

// TestEscapeHidesNoClaim: the escapes on a generated page hide no phrase of
// the forbidden-word list from the claims check.
func TestEscapeHidesNoClaim(t *testing.T) {
	t.Parallel()

	words := claimWords(t)

	for name, page := range mustGenerate(t, realInput(t)) {
		got := claims.Forbidden(name, string(page), words)
		if want := claims.Forbidden(name, escaped.ReplaceAllString(string(page), "$1"), words); !slices.Equal(got, want) {
			t.Errorf("%s: forbidden phrases %v with escapes, %v without", name, got, want)
		}
	}
}

// TestLimitsQuoteExemptsOneSentence: the claims:quote marker over the limits
// text exempts exactly one known sentence. A forbidden phrase added anywhere
// else in the limits source fails this test.
func TestLimitsQuoteExemptsOneSentence(t *testing.T) {
	t.Parallel()

	page := string(mustGenerate(t, realInput(t))[limitsPage])
	unmarked := strings.Replace(page, "<!-- claims:quote -->\n", "", 1)

	if unmarked == page {
		t.Fatal("the limits page has no claims:quote marker")
	}

	lines := strings.Split(unmarked, "\n")
	var got []string

	for _, hit := range claims.Forbidden(limitsPage, unmarked, claimWords(t)) {
		n, word, _ := strings.Cut(hit, ": ")
		var i int
		if _, err := fmt.Sscan(n, &i); err != nil || i < 1 || i > len(lines) {
			t.Fatalf("hit %q", hit)
		}

		got = append(got, word+" in "+lines[i-1])
	}

	want := []string{"guarantee in - A clean report is not a guarantee of absence of issues."}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("phrases the marker exempts (-want +got):\n%s", diff)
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
