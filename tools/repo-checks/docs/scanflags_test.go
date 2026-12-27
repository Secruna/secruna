// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package docs

import (
	"bytes"
	"io"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/cli"
)

var (
	helpFlag = regexp.MustCompile(`(?m)^\s+(?:-\w, )?(--[a-z][a-z0-9-]*)\b`)
	flagName = regexp.MustCompile(`--[a-z][a-z0-9-]*`)
)

// documentedFlags returns the flags that the Scan user guide documents: those
// in the first cell of a row of the table "Flags" and those that start a list
// item of "Automatic upload and opt-out". A flag that is only mentioned in the
// text of another entry is not documented by it.
func documentedFlags(guide string) []string {
	var flags []string

	section := ""

	for _, line := range strings.Split(guide, "\n") {
		if heading, ok := strings.CutPrefix(line, "## "); ok {
			section = heading
		}

		entry := ""

		switch {
		case section == "Flags" && strings.HasPrefix(line, "| `--"):
			entry, _, _ = strings.Cut(line, " | ")
		case section == "Automatic upload and opt-out" && strings.HasPrefix(line, "- `--"):
			entry, _, _ = strings.Cut(strings.TrimPrefix(line, "- `"), "`")
		}

		flags = append(flags, flagName.FindAllString(entry, -1)...)
	}

	return flags
}

// scanFlagProblems compares the flags of the help text with those of the
// guide. accepted reports whether the binary takes a flag that its help does
// not show.
func scanFlagProblems(help, guide string, accepted func(flag string) bool) []string {
	var shown, problems []string

	_, list, _ := strings.Cut(help, "\nFlags:\n")
	for _, m := range helpFlag.FindAllStringSubmatch(list, -1) {
		if m[1] != "--help" {
			shown = append(shown, m[1])
		}
	}

	if len(shown) == 0 {
		return []string{"secruna scan --help shows no flag"}
	}

	documented := documentedFlags(guide)

	for _, flag := range shown {
		if !slices.Contains(documented, flag) {
			problems = append(problems, "docs/scan/README.md does not document "+flag)
		}
	}

	for _, flag := range documented {
		if !slices.Contains(shown, flag) && !accepted(flag) {
			problems = append(problems, "docs/scan/README.md documents "+flag+", which secruna scan does not accept")
		}
	}

	return problems
}

// scanHelp runs `secruna scan <args> --help`, which scans nothing: the flags
// before --help are parsed, then the help is printed.
func scanHelp(t *testing.T, args ...string) (string, int) {
	t.Helper()

	var out bytes.Buffer

	code := cli.Run(t.Context(), slices.Concat([]string{"scan"}, args, []string{"--help"}), &out, io.Discard,
		cli.Build{Version: "0.0.0-test", Commit: "unknown", Date: "unknown"})

	return out.String(), code
}

// TestScanGuideDocumentsEveryFlag checks that the Scan user guide documents
// every flag of `secruna scan --help` and no flag that the binary refuses
// (NFR-1.6).
func TestScanGuideDocumentsEveryFlag(t *testing.T) {
	help, code := scanHelp(t)
	if code != 0 {
		t.Fatalf("secruna scan --help: exit code %d", code)
	}

	accepted := func(flag string) bool {
		_, code := scanHelp(t, flag)

		return code == 0
	}

	for _, problem := range scanFlagProblems(help, read(t, "docs/scan/README.md"), accepted) {
		t.Error(problem)
	}

	if accepted("--no-such-flag") {
		t.Error("an unknown flag counts as accepted: the comparison above cannot find a stale entry")
	}
}

// TestScanFlagComparisonFails proves that a missing entry, a flag that is only
// mentioned, a stale entry and an unreadable help text are found.
func TestScanFlagComparisonFails(t *testing.T) {
	const help = "Usage:\n  secruna scan --example\n\nFlags:\n      --alpha string   with --beta: text\n" +
		"  -h, --help           help for scan\n      --upload         send\n"

	const guide = "## Flags\n\n| Flag | Meaning |\n|---|---|\n| `--alpha A` | See `--beta` |\n\n" +
		"## Automatic upload and opt-out\n\n- `--upload`: default false; not with `--gamma`.\n\n## Later\n\n- `--delta`: planned.\n"

	refuse := func(string) bool { return false }

	if problems := scanFlagProblems(help, guide, refuse); len(problems) != 0 {
		t.Fatalf("matching texts: %v, want no problem", problems)
	}

	for name, tc := range map[string]struct{ help, guide, want string }{
		"missing row":    {help, strings.Replace(guide, "| `--alpha A` |", "| `alpha` |", 1), "does not document --alpha"},
		"missing item":   {help, strings.Replace(guide, "- `--upload`", "- Upload", 1), "does not document --upload"},
		"only mentioned": {help + "      --beta           text\n", guide, "does not document --beta"},
		"stale row":      {strings.Replace(help, "      --alpha string   with --beta: text\n", "", 1), guide, "documents --alpha, which"},
		"no flags":       {"Usage:\n", guide, "shows no flag"},
	} {
		if problems := scanFlagProblems(tc.help, tc.guide, refuse); len(problems) != 1 || !strings.Contains(problems[0], tc.want) {
			t.Errorf("%s: problems %q, want one with %q", name, problems, tc.want)
		}
	}
}
