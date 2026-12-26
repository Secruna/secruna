// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package changelog_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/tools/repo-checks/changelog"
)

const good = `# Changelog

Intro.

## [Unreleased]

### Added

- Feature C.

### Security

- Fix D.

## [1.2.0] - 2026-12-10

### Fixed

- Fix B.

## [1.1.0] - 2026-12-01

### Added

- Feature A.

[Unreleased]: https://github.com/acme/tool/compare/v1.2.0...HEAD
[1.2.0]: https://github.com/acme/tool/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/acme/tool/releases/tag/v1.1.0
`

func entryExamples() []struct {
	name, body string
	valid      bool
} {
	return []struct {
		name, body string
		valid      bool
	}{
		{"empty bullet", "- ", false},
		{"whitespace bullet", "- \t  ", false},
		{"backtick fence", "```text\n- Example.\n```", false},
		{"tilde fence", "~~~text\n- Example.\n~~~", false},
		{"indented fence", "   ```\n- Example.\n   ```", false},
		{"one space fence", " ```\n- Example.\n ```", false},
		{"two space fence", "  ~~~\n- Example.\n  ~~~", false},
		{"short closing fence", "````\n```\n- Example.\n````", false},
		{"different closing fence", "```\n~~~\n- Example.\n```", false},
		{"closing fence with text", "```\n```text\n- Example.\n```", false},
		{"unterminated fence", "```\n- Example.", false},
		{"ordinary entry", "- A change.", true},
		{"entry after fence", "```\n- Example.\n```\n- A change.", true},
		{"longer closing fence", "~~~\n- Example.\n~~~~\n- A change.", true},
		{"headings and links in fence", "```\n## Example\n[x]: example\n```\n- A change.", true},
		{"entry after a link definition", "[x]: https://example.com\n- A change.", false},
		{"entry after a label with prose", "[x]: more than one word\n- A change.", true},
		{"label with prose between entries", "- A change.\n[x]: more than one word\n- Last change.", true},
		{"link definition between entries", "- A change.\n[x]: https://example.com\n- Last change.", false},
		{"fence after a link definition", "- A change.\n[x]: https://example.com\n```\nExample.\n```", false},
		{"commented entry", "<!--\n- Draft.\n-->", false},
		{"entry that is only a comment", "- <!-- draft -->", false},
		{"entry that ends in a comment", "- A change. <!-- note -->", true},
		{"comment in fence", "```\n<!--\n```\n- A change.", true},
		{"indented heading", "- A change.\n ## [1.1.5] - 2026-12-05\n- Other change.", false},
		{"heading with a tab", "- A change.\n##\t[1.1.5] - 2026-12-05\n- Other change.", false},
	}
}

func TestEntriesOutsideFences(t *testing.T) {
	t.Parallel()
	for _, tc := range entryExamples() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			content := replace(t, "- Fix B.", tc.body)
			for _, prefix := range []string{"v", "ee/v"} {
				problems := changelog.Check([]byte(content), prefix, prefix+"1.2.0")
				if (len(problems) == 0) != tc.valid {
					t.Errorf("Check(%s): %v; want valid=%v", prefix, problems, tc.valid)
				}
			}
			content = replace(t, "- Feature C.\n\n### Security\n\n- Fix D.", tc.body)
			_, err := changelog.Cut([]byte(content), "v", "1.3.0", "2026-12-13")
			if (err == nil) != tc.valid {
				t.Errorf("Cut: %v; want valid=%v", err, tc.valid)
			}
		})
	}
}

// replace returns good with one change; it fails the test when old is absent.
func replace(t *testing.T, old, replacement string) string {
	t.Helper()

	if !strings.Contains(good, old) {
		t.Fatalf("the fixture does not contain %q", old)
	}

	return strings.Replace(good, old, replacement, 1)
}

// expect fails the test unless the problems are empty (want == "") or one of
// them contains want.
func expect(t *testing.T, problems []string, want string) {
	t.Helper()

	if want == "" {
		if len(problems) != 0 {
			t.Fatalf("problems = %q, want none", problems)
		}

		return
	}

	for _, problem := range problems {
		if strings.Contains(problem, want) {
			return
		}
	}

	t.Fatalf("problems = %q, want one containing %q", problems, want)
}

func TestFormat(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct{ old, replacement, want string }{
		"valid":                     {"Intro.", "Intro.", ""},
		"no Unreleased heading":     {"## [Unreleased]", "## Unreleased", "## [Unreleased]"},
		"Unreleased not first":      {"## [Unreleased]\n", "## [1.3.0] - 2026-12-11\n\n- E.\n\n## [Unreleased]\n", "## [Unreleased]"},
		"heading without a date":    {"## [1.2.0] - 2026-12-10", "## [1.2.0]", "YYYY-MM-DD"},
		"heading in another form":   {"## [1.2.0] - 2026-12-10", "## 1.2.0 (2026-12-10)", "YYYY-MM-DD"},
		"impossible date":           {"2026-12-10", "2026-13-40", "date"},
		"versions not descending":   {"## [1.1.0] - 2026-12-01", "## [1.3.0] - 2026-12-01", "descending"},
		"duplicate version":         {"## [1.1.0] - 2026-12-01", "## [1.2.0] - 2026-12-01", "descending"},
		"dates increasing":          {"## [1.1.0] - 2026-12-01", "## [1.1.0] - 2026-12-11", "date"},
		"empty released section":    {"- Fix B.\n", "", "[1.2.0] has no entry"},
		"no link of a version":      {"[1.1.0]: https://github.com/acme/tool/releases/tag/v1.1.0\n", "", "link"},
		"no link of Unreleased":     {"[Unreleased]: https://github.com/acme/tool/compare/v1.2.0...HEAD\n", "", "link"},
		"leading zero in a version": {"## [1.1.0] - 2026-12-01", "## [1.01.0] - 2026-12-01", "YYYY-MM-DD"},
		"text after the links":      {"/releases/tag/v1.1.0\n", "/releases/tag/v1.1.0\n\n- Lost.\n", "line 31: text after the first link definition"},
		"links above a section":     {"## [1.1.0] - 2026-12-01", "[x]: https://example.com\n\n## [1.1.0] - 2026-12-01", "line 23: text after the first link definition"},
		"commented section":         {"## [1.1.0] - 2026-12-01", "<!--\n## [1.1.0] - 2026-12-01", "line 21: a line starts an HTML comment"},
		"indented heading":          {"## [1.1.0] - 2026-12-01", "   ## [1.1.0] - 2026-12-01", "line 21: a level-2 heading must start with"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			expect(t, changelog.Check([]byte(replace(t, tc.old, tc.replacement)), "v", ""), tc.want)
		})
	}
}

func TestFormatRefusesOversizeAndEmptyInput(t *testing.T) {
	t.Parallel()

	expect(t, changelog.Check(nil, "v", ""), "## [Unreleased]")
	expect(t, changelog.Check(bytes.Repeat([]byte("- x\n"), 1<<19), "v", ""), "exceeds")
}

func TestReleaseTag(t *testing.T) {
	t.Parallel()

	noEntry := replace(t, "- Fix B.\n", "")

	for _, tc := range []struct {
		name, content, prefix, tag, want string
	}{
		{"final tag with its section", good, "v", "v1.2.0", ""},
		{"older final tag", good, "v", "v1.1.0", ""},
		{"missing section", good, "v", "v9.9.9", `no dated section "## [9.9.9] - YYYY-MM-DD"`},
		{"release candidate uses the section it precedes", good, "v", "v1.2.0-rc.1", ""},
		{"release candidate of a version without a section", good, "v", "v9.9.9-rc.1", "[9.9.9]"},
		{"empty section", noEntry, "v", "v1.2.0", "[1.2.0] has no entry"},
		{"Unreleased is not a release", good, "v", "vUnreleased", "is not v"},
		{"no prefix", good, "v", "1.2.0", "is not v"},
		{"two components", good, "v", "v1.2", "is not v"},
		{"build metadata", good, "v", "v1.2.0+build", "is not v"},
		{"leading zero", good, "v", "v01.2.0", "is not v"},
		{"control tag against the open prefix", good, "v", "ee/v1.2.0", "is not v"},
		{"control tag with its section", good, "ee/v", "ee/v1.2.0", ""},
		{"control tag without a section", good, "ee/v", "ee/v9.9.9", `no dated section "## [9.9.9] - YYYY-MM-DD"`},
		{"open tag against the control prefix", good, "ee/v", "v1.2.0", "is not ee/v"},
		{"tag check also checks the format", replace(t, "[Unreleased]: https://github.com/acme/tool/compare/v1.2.0...HEAD\n", ""), "v", "v1.2.0", "link"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			expect(t, changelog.Check([]byte(tc.content), tc.prefix, tc.tag), tc.want)
		})
	}
}

func TestCut(t *testing.T) {
	t.Parallel()

	got, err := changelog.Cut([]byte(good), "v", "1.3.0", "2026-12-13")
	if err != nil {
		t.Fatalf("Cut: %v", err)
	}

	want := `# Changelog

Intro.

## [Unreleased]

## [1.3.0] - 2026-12-13

### Added

- Feature C.

### Security

- Fix D.

## [1.2.0] - 2026-12-10

### Fixed

- Fix B.

## [1.1.0] - 2026-12-01

### Added

- Feature A.

[Unreleased]: https://github.com/acme/tool/compare/v1.3.0...HEAD
[1.3.0]: https://github.com/acme/tool/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/acme/tool/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/acme/tool/releases/tag/v1.1.0
`
	if diff := cmp.Diff(want, string(got)); diff != "" {
		t.Fatalf("Cut (-want +got):\n%s", diff)
	}

	expect(t, changelog.Check(got, "v", "v1.3.0"), "")

	if _, err := changelog.Cut(got, "v", "1.4.0", "2026-12-14"); err == nil || !strings.Contains(err.Error(), "no entry") {
		t.Fatalf("a second cut without new entries: err = %v, want a refusal naming the empty Unreleased", err)
	}
}

func TestCutFirstRelease(t *testing.T) {
	t.Parallel()

	first := "# Changelog\n\n## [Unreleased]\n\n### Added\n\n- Feature A.\n\n" +
		"[Unreleased]: https://github.com/acme/control/commits/main\n"

	got, err := changelog.Cut([]byte(first), "ee/v", "0.1.0", "2026-12-13")
	if err != nil {
		t.Fatalf("Cut: %v", err)
	}

	want := "# Changelog\n\n## [Unreleased]\n\n## [0.1.0] - 2026-12-13\n\n### Added\n\n- Feature A.\n\n" +
		"[Unreleased]: https://github.com/acme/control/compare/ee/v0.1.0...HEAD\n" +
		"[0.1.0]: https://github.com/acme/control/releases/tag/ee/v0.1.0\n"
	if diff := cmp.Diff(want, string(got)); diff != "" {
		t.Fatalf("Cut (-want +got):\n%s", diff)
	}

	expect(t, changelog.Check(got, "ee/v", "ee/v0.1.0"), "")
}

// Text between the Unreleased heading and its first level-3 heading describes
// the release: the cut moves it with the entries and leaves Unreleased empty.
func TestCutMovesTextBeforeTheFirstHeading(t *testing.T) {
	t.Parallel()

	content := replace(t, "## [Unreleased]\n", "## [Unreleased]\n\nA summary.\n")

	got, err := changelog.Cut([]byte(content), "v", "1.3.0", "2026-12-13")
	if err != nil {
		t.Fatalf("Cut: %v", err)
	}

	want := "## [Unreleased]\n\n## [1.3.0] - 2026-12-13\n\nA summary.\n\n### Added\n\n- Feature C.\n"
	if !strings.Contains(string(got), want) {
		t.Fatalf("after the cut:\n%s\nwant it to contain:\n%s", got, want)
	}
}

func TestCutRefuses(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ name, content, version, date, want string }{
		{"existing version", good, "1.2.0", "2026-12-13", "not above"},
		{"older version", good, "1.0.0", "2026-12-13", "not above"},
		{"not X.Y.Z", good, "1.3", "2026-12-13", "X.Y.Z"},
		{"pre-release version", good, "1.3.0-rc.1", "2026-12-13", "X.Y.Z"},
		{"impossible date", good, "1.3.0", "2026-12-32", "date"},
		{"no date", good, "1.3.0", "", "date"},
		{"date before the last release", good, "1.3.0", "2026-12-09", "date"},
		{"malformed changelog", strings.Replace(good, "## [Unreleased]", "## Unreleased", 1), "1.3.0", "2026-12-13", "Unreleased"},
		{"unknown Unreleased link", strings.Replace(good, "/compare/v1.2.0...HEAD", "/tree/main", 1), "1.3.0", "2026-12-13", "link"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			out, err := changelog.Cut([]byte(tc.content), "v", tc.version, tc.date)
			if err == nil || !strings.Contains(err.Error(), tc.want) || out != nil {
				t.Fatalf("Cut = %q, %v; want no output and an error containing %q", out, err, tc.want)
			}
		})
	}
}

// run runs the check and returns its exit code and its standard error.
func run(t *testing.T, args ...string) (int, string) {
	t.Helper()

	var stdout, stderr bytes.Buffer
	code := changelog.Main(context.Background(), args, &stdout, &stderr)

	return code, stderr.String()
}

func TestMain(t *testing.T) {
	t.Parallel()

	file := filepath.Join(t.TempDir(), "CHANGELOG.md")
	if err := os.WriteFile(file, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}

	if code, stderr := run(t, "-file", file); code != 0 {
		t.Fatalf("format of a valid file: exit %d, stderr %q", code, stderr)
	}

	if code, stderr := run(t, "-file", file, "-tag", "v9.9.9"); code != 1 || !strings.Contains(stderr, "[9.9.9]") {
		t.Fatalf("tag without a section: exit %d, stderr %q; want 1 naming [9.9.9]", code, stderr)
	}

	if code, stderr := run(t, "-file", file, "-prefix", "ee/v", "-tag", "ee/v9.9.9"); code != 1 || !strings.Contains(stderr, "[9.9.9]") {
		t.Fatalf("control tag without a section: exit %d, stderr %q; want 1 naming [9.9.9]", code, stderr)
	}

	for _, args := range [][]string{
		{"-file", filepath.Join(t.TempDir(), "missing.md")},
		{"-file", file, "-cut", "9.9.9"},
		{"-file", file, "-unknown"},
		{"-file", file, "extra"},
		{"-file", file, "-prefix", ""},
	} {
		if code, _ := run(t, args...); code != 2 {
			t.Errorf("%q: exit %d, want 2", args, code)
		}
	}

	if code, stderr := run(t, "-file", file, "-cut", "9.9.9", "-date", "2026-12-13"); code != 0 {
		t.Fatalf("cut: exit %d, stderr %q", code, stderr)
	}

	content, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(content), "## [Unreleased]\n\n## [9.9.9] - 2026-12-13\n\n### Added\n\n- Feature C.\n") {
		t.Fatalf("after the cut:\n%s", content)
	}

	if code, stderr := run(t, "-file", file, "-tag", "v9.9.9"); code != 0 {
		t.Fatalf("tag after the cut: exit %d, stderr %q", code, stderr)
	}

	if code, _ := run(t, "-file", file, "-cut", "9.9.10", "-date", "2026-12-13"); code != 1 {
		t.Fatalf("a cut of an empty Unreleased: exit %d, want 1", code)
	}
}

// The changelog of this repository is valid and has the sections of the
// releases made so far.
func TestRepositoryChangelog(t *testing.T) {
	t.Parallel()

	content, err := os.ReadFile("../../../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}

	for _, tag := range []string{"", "v0.1.0", "v0.1.1", "v0.1.2"} {
		expect(t, changelog.Check(content, "v", tag), "")
	}
}
