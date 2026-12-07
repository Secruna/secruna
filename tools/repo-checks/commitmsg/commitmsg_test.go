// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package commitmsg_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/commitmsg"
)

func TestCheckAcceptsWellFormedMessages(t *testing.T) {
	t.Parallel()

	for _, message := range []string{
		"feat(scan): parse JSONC with positions",
		"build: bootstrap the toolchain\n\nTwo Go modules and one workspace.\n\nRefs: #1\n",
		"fix(pkg)!: reject duplicate members\n",
		"perf(scan): evaluate the rules of a unit concurrently",
		"docs: describe the layout\n# Please enter the commit message\n# On branch main\n",
		"Merge branch 'feature/parse-jsonc'",
		"Revert \"feat(scan): parse JSONC with positions\"\n\nThis reverts commit 0123abc.",
	} {
		if problems := commitmsg.Check(message); len(problems) != 0 {
			t.Errorf("Check(%q) = %q, want no problem", message, problems)
		}
	}
}

func TestCheckReportsProblems(t *testing.T) {
	t.Parallel()

	robot := string(rune(0x1F916))

	for name, tc := range map[string]struct {
		message string
		want    string
	}{
		"empty":                  {"\n\n", "empty"},
		"no type":                {"Add the parser", "Conventional Commits"},
		"unknown type":           {"feature(scan): add the parser", "Conventional Commits"},
		"upper-case scope":       {"feat(Scan): add the parser", "Conventional Commits"},
		"no text after the type": {"feat(scan): ", "Conventional Commits"},
		"subject too long":       {"feat(scan): " + strings.Repeat("x", 61), "at most 72"},
		"second line not blank":  {"feat(scan): add the parser\nmore text", "second line"},
		"co-author trailer":      {"feat(scan): add the parser\n\nCo-Authored-By: Claude <noreply@anthropic.com>", "attribution"},
		"generated-with footer":  {"feat(scan): add the parser\n\nGenerated with an assistant", "attribution"},
		"emoji":                  {"feat(scan): add the parser\n\n" + robot + " done", "emoji"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			problems := commitmsg.Check(tc.message)
			if !slices.ContainsFunc(problems, func(problem string) bool { return strings.Contains(problem, tc.want) }) {
				t.Fatalf("Check = %q, want a problem containing %q", problems, tc.want)
			}
		})
	}
}

func TestSplitLog(t *testing.T) {
	t.Parallel()

	got := commitmsg.SplitLog("abc1234\x00feat: one\n\nbody\n\x01\ndef5678\x00fix: two\n\x01\n")
	want := [][2]string{{"abc1234", "feat: one\n\nbody\n"}, {"def5678", "fix: two\n"}}

	if !slices.Equal(got, want) {
		t.Fatalf("SplitLog = %q, want %q", got, want)
	}
}

func TestPublishedExemptions(t *testing.T) {
	t.Parallel()
	if !commitmsg.Exempt("8d7085c") {
		t.Error("the published commit 8d7085c is not exempt")
	}
	for _, hash := range []string{"", "8d70", "0000000", "subject"} {
		if commitmsg.Exempt(hash) {
			t.Errorf("%q is exempt", hash)
		}
	}
}
