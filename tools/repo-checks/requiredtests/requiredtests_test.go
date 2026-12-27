// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package requiredtests_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/kit"
	"github.com/secruna/secruna/tools/repo-checks/requiredtests"
)

const pkg = "example.test/acme/guard"

const manifest = `# required tests
tests:
  - package: example.test/acme/guard
    test: TestDeniesByDefault
    requirements: [SEC-3, NFR-0.7]
  - package: example.test/acme/guard
    test: TestTable/empty_list
    requirements: [SEC-4]
`

// event renders one line of "go test -json" output.
func event(action, test string) string {
	return `{"Time":"2026-01-01T00:00:00Z","Action":"` + action + `","Package":"` + pkg + `","Test":"` + test + `"}` + "\n"
}

func TestParseManifest(t *testing.T) {
	t.Parallel()

	got, err := requiredtests.ParseManifest(manifest)
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}

	want := []requiredtests.Entry{
		{Package: pkg, Test: "TestDeniesByDefault", Requirements: []string{"SEC-3", "NFR-0.7"}, Line: 3},
		{Package: pkg, Test: "TestTable/empty_list", Requirements: []string{"SEC-4"}, Line: 6},
	}
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("ParseManifest = %+v, want %+v", got, want)
	}
}

// A manifest the check cannot read in full is an error, never an empty list.
func TestParseManifestRefusesWhatItDoesNotUnderstand(t *testing.T) {
	t.Parallel()

	for name, content := range map[string]string{
		"empty":                "",
		"only comments":        "# nothing\n",
		"no entries":           "tests:\n",
		"unknown key":          strings.Replace(manifest, "    test: TestDeniesByDefault", "    test: TestDeniesByDefault\n    owner: alice", 1),
		"entry without test":   strings.Replace(manifest, "    test: TestDeniesByDefault\n", "", 1),
		"entry without a req":  strings.Replace(manifest, "    requirements: [SEC-4]\n", "", 1),
		"empty requirements":   strings.Replace(manifest, "[SEC-4]", "[]", 1),
		"bad requirement id":   strings.Replace(manifest, "[SEC-4]", "[security]", 1),
		"duplicate entry":      manifest + "  - package: example.test/acme/guard\n    test: TestDeniesByDefault\n    requirements: [SEC-3]\n",
		"tab indentation":      strings.Replace(manifest, "    test: TestDeniesByDefault", "\ttest: TestDeniesByDefault", 1),
		"flow style":           "tests: [{package: a, test: TestA, requirements: [SEC-1]}]\n",
		"second top-level key": manifest + "other:\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if entries, err := requiredtests.ParseManifest(content); err == nil {
				t.Fatalf("ParseManifest = %v, nil; want an error", entries)
			}
		})
	}
}

// Every damaged form of a valid manifest (cut at each byte, one byte replaced, one line dropped, doubled or moved
// down) is refused or read in full: an accepted manifest has one entry per package line, each with a test and
// requirements, so damage never drops a listed test in silence.
func TestParseManifestNeverDropsAnEntryInSilence(t *testing.T) {
	t.Parallel()

	damaged := []string{manifest}
	for i := range len(manifest) {
		damaged = append(damaged, manifest[:i])
		for _, b := range []string{"", " ", "\n", "\r", "\t", "#", ":", "-", "[", "]", ",", "\x00", "\xff"} {
			damaged = append(damaged, manifest[:i]+b+manifest[i+1:])
		}
	}

	lines := strings.SplitAfter(manifest, "\n")
	for i := range lines {
		damaged = append(damaged,
			strings.Join(slices.Concat(lines[:i], lines[i+1:]), ""),
			strings.Join(slices.Concat(lines[:i+1], lines[i:]), ""))
		if i+1 < len(lines) {
			damaged = append(damaged, strings.Join(slices.Concat(lines[:i], lines[i+1:i+2], lines[i:i+1], lines[i+2:]), ""))
		}
	}

	accepted := 0
	for _, content := range damaged {
		entries, err := requiredtests.ParseManifest(content)
		if err != nil {
			if len(entries) != 0 {
				t.Errorf("ParseManifest(%q) = %d entries with the error %v", content, len(entries), err)
			}

			continue
		}

		accepted++
		listed := 0
		for _, line := range strings.Split(content, "\n") {
			if !strings.HasPrefix(line, "#") && strings.Contains(line, "package:") {
				listed++
			}
		}

		if len(entries) == 0 || len(entries) != listed {
			t.Errorf("ParseManifest(%q) = %d entries, want the %d listed", content, len(entries), listed)
		}

		for _, entry := range entries {
			if entry.Package == "" || entry.Test == "" || len(entry.Requirements) == 0 {
				t.Errorf("ParseManifest(%q) accepted the incomplete entry %+v", content, entry)
			}
		}
	}

	if accepted == 0 {
		t.Error("no form was accepted: the test compared nothing")
	}
}

// The three ways a listed test disappears from a passing run: deleted, skipped, renamed; and a failed one.
func TestCheckDetectsDeletedSkippedRenamedAndFailedTests(t *testing.T) {
	t.Parallel()

	entries, err := requiredtests.ParseManifest(manifest)
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}

	passing := event("run", "TestDeniesByDefault") + event("pass", "TestDeniesByDefault") +
		event("run", "TestTable") + event("pass", "TestTable/empty_list") + event("pass", "TestTable")

	for name, tc := range map[string]struct {
		output string
		want   []string
	}{
		"all pass": {passing, nil},
		"deleted": {
			event("pass", "TestTable/empty_list"),
			[]string{"TestDeniesByDefault: absent (deleted, renamed or not run)"},
		},
		"skipped": {
			strings.Replace(passing, event("pass", "TestDeniesByDefault"), event("skip", "TestDeniesByDefault"), 1),
			[]string{"TestDeniesByDefault: skipped"},
		},
		"renamed": {
			strings.ReplaceAll(passing, "TestDeniesByDefault", "TestDeniesUnlessAllowed"),
			[]string{"TestDeniesByDefault: absent (deleted, renamed or not run)"},
		},
		"failed": {
			strings.Replace(passing, event("pass", "TestDeniesByDefault"), event("fail", "TestDeniesByDefault"), 1),
			[]string{"TestDeniesByDefault: failed"},
		},
		"skipped subtest": {
			strings.Replace(passing, event("pass", "TestTable/empty_list"), event("skip", "TestTable/empty_list"), 1),
			[]string{"TestTable/empty_list: skipped"},
		},
		"other package": {
			strings.ReplaceAll(passing, pkg, "example.test/acme/other"),
			[]string{"TestDeniesByDefault: absent (deleted, renamed or not run)", "TestTable/empty_list: absent (deleted, renamed or not run)"},
		},
		"pass then skip": {
			passing + event("skip", "TestDeniesByDefault"),
			[]string{"TestDeniesByDefault: skipped"},
		},
		// Go reports a parent as passed when its subtests
		// skip; a listed test counts as skipped when any subtest skipped.
		"listed parent passes, its subtests skip": {
			strings.Replace(passing, event("pass", "TestDeniesByDefault"),
				event("skip", "TestDeniesByDefault/case")+event("pass", "TestDeniesByDefault"), 1),
			[]string{"TestDeniesByDefault: skipped"},
		},
		"listed subtest passes, its own subtest fails": {
			strings.Replace(passing, event("pass", "TestTable/empty_list"),
				event("fail", "TestTable/empty_list/inner")+event("pass", "TestTable/empty_list"), 1),
			[]string{"TestTable/empty_list: failed"},
		},
		"a sibling with a longer name is not a subtest": {
			passing + event("skip", "TestDeniesByDefaultSlow"),
			nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			outcomes, err := requiredtests.Outcomes(strings.NewReader(tc.output))
			if err != nil {
				t.Fatalf("Outcomes: %v", err)
			}

			var got []string
			for _, finding := range requiredtests.Check(entries, outcomes) {
				got = append(got, finding.Entry.Test+": "+finding.Problem)
			}

			if !slices.Equal(tc.want, got) {
				t.Fatalf("findings = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestMainExitCodes(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "required-tests.yaml")
	passing := filepath.Join(dir, "pass.json")
	skipped := filepath.Join(dir, "skip.json")
	garbage := filepath.Join(dir, "garbage.json")

	write := func(path, content string) {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
	}

	write(manifestPath, manifest)
	write(passing, event("pass", "TestDeniesByDefault")+event("pass", "TestTable/empty_list"))
	write(skipped, event("skip", "TestDeniesByDefault")+event("pass", "TestTable/empty_list"))
	write(garbage, "no events here\n")

	for name, tc := range map[string]struct {
		args   []string
		code   int
		stdout string
	}{
		"pass":             {[]string{"-manifest", manifestPath, "-report", passing}, kit.ExitClean, "required-tests: 2 listed tests, 0 problems\n"},
		"skip":             {[]string{"-manifest", manifestPath, "-report", skipped}, kit.ExitViolation, "required-tests.yaml:3: " + pkg + " TestDeniesByDefault [SEC-3 NFR-0.7]: skipped\n"},
		"no test events":   {[]string{"-manifest", manifestPath, "-report", garbage}, kit.ExitCannotRun, ""},
		"no report":        {[]string{"-manifest", manifestPath, "-report", filepath.Join(dir, "absent.json")}, kit.ExitCannotRun, ""},
		"report not given": {[]string{"-manifest", manifestPath}, kit.ExitCannotRun, ""},
		"no manifest":      {[]string{"-manifest", filepath.Join(dir, "absent.yaml"), "-report", passing}, kit.ExitCannotRun, ""},
		"packages":         {[]string{"-manifest", manifestPath, "-packages"}, kit.ExitClean, pkg + "\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			code := requiredtests.Main(context.Background(), tc.args, &stdout, &stderr)
			if code != tc.code {
				t.Fatalf("exit code = %d, want %d; stdout %q, stderr %q", code, tc.code, stdout.String(), stderr.String())
			}

			if !strings.HasPrefix(stdout.String(), tc.stdout) {
				t.Fatalf("stdout = %q, want it to start with %q", stdout.String(), tc.stdout)
			}
		})
	}
}

// The repository's own manifest parses and is not empty.
func TestRepositoryManifestParses(t *testing.T) {
	t.Parallel()

	content, err := os.ReadFile("../../../testdata/required-tests.yaml")
	if err != nil {
		t.Fatalf("read the manifest: %v", err)
	}

	entries, err := requiredtests.ParseManifest(string(content))
	if err != nil || len(entries) == 0 {
		t.Fatalf("ParseManifest = %d entries, %v; want at least one and no error", len(entries), err)
	}
}

// TestMainPrintsTheOutputOfFailedTests: a failed listed test prints what go test wrote for it and its failing subtest,
// without the === RUN lines and without the output of passing tests.
func TestMainPrintsTheOutputOfFailedTests(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "required-tests.yaml")
	report := filepath.Join(dir, "fail.json")
	out := func(test, text string) string {
		return `{"Action":"output","Package":"` + pkg + `","Test":"` + test + `","Output":"` + text + `\n"}` + "\n"
	}
	content := out("TestDeniesByDefault", "=== RUN   TestDeniesByDefault") +
		out("TestDeniesByDefault", "    deny_test.go:12: got allow, want deny") +
		event("fail", "TestDeniesByDefault") +
		out("TestTable/empty_list", "    table_test.go:3: this subtest passed") +
		event("pass", "TestTable/empty_list")
	for path, body := range map[string]string{manifestPath: manifest, report: content} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var stdout, stderr bytes.Buffer
	if code := requiredtests.Main(context.Background(), []string{"-manifest", manifestPath, "-report", report}, &stdout, &stderr); code != kit.ExitViolation {
		t.Fatalf("exit code = %d; stdout %q", code, stdout.String())
	}
	got := stdout.String()
	if !strings.Contains(got, "    |     deny_test.go:12: got allow, want deny\n") {
		t.Errorf("the failure output is missing:\n%s", got)
	}
	for _, unwanted := range []string{"=== RUN", "this subtest passed"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("stdout holds %q:\n%s", unwanted, got)
		}
	}
}
