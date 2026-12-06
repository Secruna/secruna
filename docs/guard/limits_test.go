// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package guarddocs

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// section returns the text of limits.md between the heading and the next "## " heading.
func section(t *testing.T, page, heading string) string {
	t.Helper()
	i := strings.Index(page, "\n## "+heading+"\n")
	if i < 0 {
		t.Fatalf("limits.md has no section %q", heading)
	}
	rest := page[i+len(heading)+5:]
	if j := strings.Index(rest, "\n## "); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

// TestLimitsPageKeepsEveryStatedLimit: the hook-model list keeps each limit of the runtime's stated
// limits and the classification list keeps each of its seven limits, identified by a phrase each.
func TestLimitsPageKeepsEveryStatedLimit(t *testing.T) {
	data, err := os.ReadFile("limits.md")
	if err != nil {
		t.Fatal(err)
	}
	page := string(data)
	for _, c := range []struct {
		heading string
		phrases []string
	}{
		{"Limits of the hook model", []string{
			"Hooks are not a security boundary on any client",
			"Codex: there is no native Ask from hooks",
			"Cursor: Ask is native at most for shell and MCP calls",
			"The session mode is inferred from signals",
			"tamper-evident, not tamper-proof",
			"rely on a person reading the action summary",
			"Actions outside the hook path are not seen",
			"do not all use the same confirmation",
		}},
		{"Limits of classification", []string{
			"not what a program does after it starts",
			"Classification is a heuristic over command text",
			"Host extraction sees only syntactically visible destinations",
			"Path case folding is by operating system, not by volume",
			"Secret detection is pattern-based",
			"PowerShell and `cmd` command lines are classified by a coarse rule",
			"`apply_patch` grammar are unverified",
		}},
	} {
		body := section(t, page, c.heading)
		for i, p := range c.phrases {
			item := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(string(rune('1'+i))+". "))
			if !item.MatchString(body) {
				t.Errorf("%s: item %d missing", c.heading, i+1)
			}
			if !strings.Contains(strings.Join(strings.Fields(body), " "), p) {
				t.Errorf("%s: limit %q missing", c.heading, p)
			}
		}
	}
}

// TestNoContainmentClaim: no page of the guide and no line of the README claims containment or a
// guarantee.
func TestNoContainmentClaim(t *testing.T) {
	pages, err := filepath.Glob("*.md")
	if err != nil || len(pages) == 0 {
		t.Fatalf("no pages found (%v)", err)
	}
	pages = append(pages, filepath.Join("..", "..", "README.md"))
	claim := regexp.MustCompile(`(?i)contain(ment|s threats)|guarantee`)
	for _, p := range pages {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if m := claim.FindString(string(data)); m != "" {
			t.Errorf("%s contains %q", p, m)
		}
	}
}
