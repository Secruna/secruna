// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package names_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/kit"
	"github.com/secruna/secruna/tools/repo-checks/names"
)

// The terms below are synthetic. No real name may appear in this file.
const syntheticList = `# synthetic deny-list for tests
zorblax
quuxcorp ltd
frobnitz
wibble-wobble
xyzq
re:gr[ae]ult[0-9]+
`

func mustParse(t *testing.T) []names.Term {
	t.Helper()

	terms, err := names.Parse(syntheticList)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	return terms
}

func envWith(list string, set bool, home string) names.Env {
	return names.Env{
		LookupEnv: func(key string) (string, bool) {
			if key == names.EnvList && set {
				return list, true
			}

			return "", false
		},
		HomeDir: func() (string, error) { return home, nil },
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func TestParseRejectsMissingEmptyAndShortLists(t *testing.T) {
	t.Parallel()

	for name, content := range map[string]string{
		"empty":         "",
		"comments only": "# nothing\n\n# here\n",
		"four entries":  "alpha1\nbravo2\ncharlie3\ndelta4\n",
		"bad regexp":    "alpha1\nbravo2\ncharlie3\ndelta4\nre:([unclosed\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			terms, err := names.Parse(content)
			if !errors.Is(err, names.ErrListMissing) {
				t.Fatalf("Parse error = %v, want ErrListMissing", err)
			}

			if terms != nil {
				t.Fatalf("Parse returned %d terms with an error, want none", len(terms))
			}
		})
	}
}

func TestParseNeverEchoesAnInvalidExpression(t *testing.T) {
	t.Parallel()

	_, err := names.Parse("alpha1\nbravo2\ncharlie3\ndelta4\nre:([sentinelvalue\n")
	if err == nil || strings.Contains(err.Error(), "sentinelvalue") {
		t.Fatalf("Parse error = %v, want an error that does not quote the entry", err)
	}
}

func TestMatchRules(t *testing.T) {
	t.Parallel()

	terms := mustParse(t)

	for _, tc := range []struct {
		name string
		text string
		want []int
	}{
		{"plain term", "built for zorblax last year", []int{1}},
		{"case-insensitive", "ZorBlax", []int{1}},
		{"term split by a separator", "the zor-blax tenant", []int{1}},
		{"term with a space written with an underscore", "quuxcorp_ltd", []int{2}},
		{"term with a hyphen written without it", "wibblewobble", []int{4}},
		{"short term as a word", "ticket for xyzq.", []int{5}},
		{"short term inside a longer word does not match", "abxyzqcd", nil},
		{"short term split by a separator does not match", "xy-zq", nil},
		{"regular expression", "see grault42", []int{6}},
		{"two terms on one line", "frobnitz and zorblax", []int{1, 3}},
		{"clean text", "nothing to see at example.com", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := names.Match(terms, tc.text); !slices.Equal(got, tc.want) {
				t.Fatalf("Match(%q) = %v, want %v", tc.text, got, tc.want)
			}
		})
	}
}

// TestCanaryDetectsAListedTermInAFile is the "a detector that matches nothing
// fails" canary. It must fail in a build with the tag sabotage_denylist_empty
// (make negative-controls).
func TestCanaryDetectsAListedTermInAFile(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	writeFile(t, filepath.Join(root, "docs", "notes.md"), "first line\nwritten for Zorblax in 2025\n")
	writeFile(t, filepath.Join(root, "frobnitz-export.csv"), "a,b\n")
	writeFile(t, filepath.Join(root, "clean.txt"), "nothing here\n")

	hits, scanned, err := names.ScanFiles(mustParse(t), root, []string{"clean.txt", "docs/notes.md", "frobnitz-export.csv", "gone.txt"})
	if err != nil {
		t.Fatalf("ScanFiles: %v", err)
	}

	if scanned != 3 {
		t.Errorf("scanned = %d files, want 3 (the missing file is skipped)", scanned)
	}

	want := []names.Hit{
		{Place: "docs/notes.md", Line: 2, Ordinal: 1},
		{Place: "frobnitz-export.csv", Line: 0, Ordinal: 3},
	}
	if !slices.Equal(hits, want) {
		t.Fatalf("hits = %v, want %v", hits, want)
	}
}

func TestScanFilesFailsOnAnUnreadableFile(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "sub"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	writeFile(t, filepath.Join(root, "sub", "locked.txt"), "zorblax\n")

	if err := os.Chmod(filepath.Join(root, "sub", "locked.txt"), 0); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	// Where file modes do not stop a read (Windows; a process running as root), there is no
	// unreadable file to assert on.
	if probe, err := os.Open(filepath.Join(root, "sub", "locked.txt")); err == nil {
		_ = probe.Close()

		t.Log("this platform or user can read a file of mode 0: nothing to assert")

		return
	}

	if _, _, err := names.ScanFiles(mustParse(t), root, []string{"sub/locked.txt"}); err == nil {
		t.Fatal("ScanFiles succeeded on an unreadable file, want an error: an unread file is not a clean file")
	}
}

func TestMainFailsClosedWithoutAUsableList(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	shortList := filepath.Join(t.TempDir(), "short.txt")
	writeFile(t, shortList, "alpha1\nbravo2\n")

	for name, tc := range map[string]struct {
		args []string
		env  names.Env
	}{
		"file absent, variable unset": {nil, envWith("", false, home)},
		"variable set but empty":      {nil, envWith("", true, home)},
		"variable with four entries":  {nil, envWith("alpha1\nbravo2\ncharlie3\ndelta4", true, home)},
		"list flag names no file":     {[]string{"-list", filepath.Join(home, "absent.txt")}, envWith(syntheticList, true, home)},
		"list flag names a short one": {[]string{"-list", shortList}, envWith(syntheticList, true, home)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			code := names.Main(context.Background(), tc.args, &stdout, &stderr, tc.env)
			if code != kit.ExitCannotRun {
				t.Fatalf("exit code = %d, want %d", code, kit.ExitCannotRun)
			}

			if !strings.Contains(stderr.String(), "deny-list missing: failing closed") {
				t.Fatalf("stderr = %q, want the fail-closed message", stderr.String())
			}

			if stdout.Len() != 0 {
				t.Fatalf("stdout = %q, want nothing: no summary may be printed without a list", stdout.String())
			}
		})
	}
}

// TestCanaryMainReportsAMatchWithoutDisclosingIt must also fail in a build
// with the tag sabotage_denylist_empty.
func TestCanaryMainReportsAMatchWithoutDisclosingIt(t *testing.T) {
	t.Parallel()

	message := filepath.Join(t.TempDir(), "COMMIT_EDITMSG")
	writeFile(t, message, "fix(scan): handle empty input\n\nReported by QuuxCorp Ltd on their staging tenant.\n")

	var stdout, stderr bytes.Buffer

	code := names.Main(context.Background(), []string{"-text", message}, &stdout, &stderr, envWith(syntheticList, true, t.TempDir()))
	if code != kit.ExitViolation {
		t.Fatalf("exit code = %d, want %d; stderr: %s", code, kit.ExitViolation, stderr.String())
	}

	output := stdout.String() + stderr.String()
	if !strings.Contains(output, "COMMIT_EDITMSG:3: deny-list term #2") {
		t.Fatalf("output = %q, want the place, the line and the ordinal", output)
	}

	for _, secret := range []string{"quuxcorp", "QuuxCorp", "staging tenant", "zorblax"} {
		if strings.Contains(output, secret) {
			t.Fatalf("output discloses %q: %q", secret, output)
		}
	}
}

func TestMainPassesOnCleanText(t *testing.T) {
	t.Parallel()

	message := filepath.Join(t.TempDir(), "COMMIT_EDITMSG")
	writeFile(t, message, "docs: describe the placeholder\n")

	var stdout, stderr bytes.Buffer

	code := names.Main(context.Background(), []string{"-text", message}, &stdout, &stderr, envWith(syntheticList, true, t.TempDir()))
	if code != kit.ExitClean {
		t.Fatalf("exit code = %d, want %d; stderr: %s", code, kit.ExitClean, stderr.String())
	}

	if !strings.Contains(stdout.String(), "6 deny-list terms, 0 matches") {
		t.Fatalf("stdout = %q, want the summary line", stdout.String())
	}
}

func TestMainReadsTheListFromTheHomeDirectoryByDefault(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	writeFile(t, filepath.Join(home, filepath.FromSlash(names.DefaultListPath)), syntheticList)

	message := filepath.Join(t.TempDir(), "note.txt")
	writeFile(t, message, "about frobnitz\n")

	var stdout, stderr bytes.Buffer

	code := names.Main(context.Background(), []string{"-text", message}, &stdout, &stderr, envWith("", false, home))
	if code != kit.ExitViolation {
		t.Fatalf("exit code = %d, want %d; stderr: %s", code, kit.ExitViolation, stderr.String())
	}
}
