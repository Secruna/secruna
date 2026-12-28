// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/rules"
)

// The checks of TestCatalogueComplete on what the binary prints: the rule
// count of each report format that has one, and `rules show`. The md report
// prints the rules version without a count.

// countFormats are the report formats that print a rule count.
func countFormats() []string { return []string{"table", "json", "html"} }

// reportCount is the rule count printed in a report of format; false when the
// report has none, more than one or one that is not a number.
func reportCount(format, out string) (int, bool) {
	switch format {
	case "table":
		header, _, _ := strings.Cut(out, "\n")

		return headerCount(header)
	case "json":
		var res struct {
			Tool struct {
				RulesCount *int `json:"rules_count"`
			} `json:"tool"`
		}
		if json.Unmarshal([]byte(out), &res) != nil || res.Tool.RulesCount == nil {
			return 0, false
		}

		return *res.Tool.RulesCount, true
	case "html":
		m := regexp.MustCompile(`<p class="meta">Secruna \S+ · rules \S+ \((\d+) rules?\) · `).FindAllStringSubmatch(out, -1)
		if len(m) != 1 {
			return 0, false
		}

		n, err := strconv.Atoi(m[0][1])

		return n, err == nil
	default:
		return 0, false
	}
}

// asiNameTable reads the category names of §1.2; every category has one.
func asiNameTable(doc string) (map[string]string, error) {
	if _, err := asiTable(doc); err != nil { // exactly ASI01 to ASI10, once each
		return nil, err
	}

	_, sec, _ := strings.Cut(doc, "\n### 1.2 ")
	sec, _, _ = strings.Cut(sec, "\n#")
	names := map[string]string{}

	for _, m := range regexp.MustCompile(`(?m)^\| (ASI\d\d) \| ([^|]+) \|`).FindAllStringSubmatch(sec, -1) {
		if names[m[1]] = strings.TrimSpace(m[2]); names[m[1]] == "" {
			return nil, errors.New("§1.2 " + m[1] + " has no name")
		}
	}

	return names, nil
}

// showProblems compares the header of `rules show` with the catalogue row:
// id, title, target, default severity, and the ASI categories with the names
// of §1.2.
func showProblems(out string, row catalogueRow, names map[string]string) []string {
	lines := strings.SplitN(out, "\n", 4)
	if len(lines) != 4 {
		return []string{"no header of three lines"}
	}

	var p []string

	if want := row.ID + "  " + row.Title; lines[0] != want {
		p = append(p, fmt.Sprintf("first line %q, catalogue %q", lines[0], want))
	}

	m := regexp.MustCompile(`^Target   (\S+) +Default severity  ([a-z]+)(?: \(.+\))?$`).FindStringSubmatch(lines[1])
	if m == nil || m[1] != row.Target || m[2] != row.Severity {
		p = append(p, fmt.Sprintf("second line %q, catalogue target %q and default severity %q", lines[1], row.Target, row.Severity))
	}

	want := make([]string, 0, len(row.ASI))
	for _, id := range row.ASI {
		want = append(want, id+" "+names[id])
	}

	cell, ok := strings.CutPrefix(lines[2], "OWASP    ")
	if got := slices.Sorted(slices.Values(strings.Split(cell, " · "))); !ok || !slices.Equal(got, want) {
		p = append(p, fmt.Sprintf("third line %q, catalogue %q", lines[2], want))
	}

	return p
}

// draftProblems checks the rules of the CI systems other than GitHub Actions:
// they are drafts, so they stay experimental with low confidence until the
// precision review has covered them (NFR-1.2).
func draftProblems(set []*rules.Rule) []string {
	var p []string

	seen := map[string]bool{"gitlab-ci": false, "azure-pipelines": false, "bitbucket-pipelines": false, "circleci": false}
	for _, r := range set {
		if _, draft := seen[r.Target]; !draft {
			continue
		}

		seen[r.Target] = true

		if r.Confidence != "low" || r.StatusOrDefault() != "experimental" {
			p = append(p, fmt.Sprintf("%s: confidence %s, status %s; want low and experimental", r.ID, r.Confidence, r.StatusOrDefault()))
		}
	}

	for _, target := range slices.Sorted(maps.Keys(seen)) {
		if !seen[target] {
			p = append(p, "no rule of target "+target)
		}
	}

	return p
}

// TestCatalogueDraftRules: every rule of a draft CI family is experimental
// with low confidence; a rule raised to high confidence is caught.
func TestCatalogueDraftRules(t *testing.T) {
	t.Parallel()

	var cat rules.Catalogue

	set, err := cat.All()
	if err != nil {
		t.Fatal(err)
	}

	for _, p := range draftProblems(set) {
		t.Error(p)
	}

	i := slices.IndexFunc(set, func(r *rules.Rule) bool { return r.ID == "SCN-626" })
	if i < 0 {
		t.Fatal("no rule SCN-626")
	}

	for name, edit := range map[string]func(*rules.Rule){
		"confidence": func(r *rules.Rule) { r.Confidence = "high" },
		"status":     func(r *rules.Rule) { r.Status = "" },
	} {
		changed, set := *set[i], slices.Clone(set)
		edit(&changed)
		set[i] = &changed

		if p := draftProblems(set); len(p) != 1 || !strings.HasPrefix(p[0], "SCN-626: ") {
			t.Errorf("%s of SCN-626 changed: %v, want one problem of SCN-626", name, p)
		}
	}

	if p := draftProblems(nil); len(p) != 4 {
		t.Errorf("no rules: %v, want a problem for each of the four targets", p)
	}
}

// TestCatalogueOutputCheckers is the negative control of reportCount,
// asiNameTable and showProblems.
func TestCatalogueOutputCheckers(t *testing.T) {
	t.Parallel()

	const meta = `<p class="meta">Secruna 0.1.0 · rules 2026.11 (46 rules) · scope repo</p>`

	for format, out := range map[string]string{
		"table": "Secruna Scan 0.1.0 · rules 2026.11 (46) · repo .\n",
		"json":  `{"tool":{"rules_count":46}}`,
		"html":  meta,
	} {
		if n, ok := reportCount(format, out); !ok || n != 46 {
			t.Errorf("%s: count %d, %v; want 46", format, n, ok)
		}
	}

	for _, c := range [][2]string{
		{"table", ""},
		{"json", ""},
		{"json", `{"tool":{}}`},
		{"json", `{"tool":{"rules_count":"46"}}`},
		{"html", ""},
		{"html", meta + meta},
		{"html", strings.Replace(meta, " (46 rules)", "", 1)},
		{"md", meta},
	} {
		if n, ok := reportCount(c[0], c[1]); ok {
			t.Errorf("%s %q: count %d, want none", c[0], c[1], n)
		}
	}

	doc, err := os.ReadFile(catalogueDoc)
	if err != nil {
		t.Fatal(err)
	}

	names, err := asiNameTable(string(doc))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := asiNameTable(strings.Replace(asiDoc("SCN-601"), "| ASI02 | Name |", "| ASI02 |  |", 1)); err == nil {
		t.Error("a category without a name parsed")
	}

	row := catalogueRow{ID: "SCN-601", Title: "A title", Target: "gha", Severity: "critical", ASI: []string{"ASI01", "ASI03"}}
	good := "SCN-601  A title\nTarget   gha        Default severity  critical (high when gate present)\n" +
		"OWASP    ASI03 Identity & Privilege Abuse · ASI01 Agent Goal Hijack\n\nWhat is checked\n"

	if p := showProblems(good, row, names); len(p) != 0 {
		t.Fatalf("a correct header: %v", p)
	}

	for old, changed := range map[string]string{
		"A title":                     "Another title",
		"gha ":                        "mcp ",
		"critical (":                  "high (",
		"Agent Goal Hijack":           "Goal Hijack",
		" · ASI01 Agent Goal Hijack":  "",
		"OWASP    ":                   "",
		"SCN-601  A title\nTarget   ": "SCN-601  A title Target   ",
	} {
		if p := showProblems(strings.Replace(good, old, changed, 1), row, names); len(p) == 0 {
			t.Errorf("%q replaced by %q passed", old, changed)
		}
	}

	if p := showProblems("", row, names); len(p) == 0 {
		t.Error("an empty output passed")
	}
}
