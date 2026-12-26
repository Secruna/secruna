// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claims

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/rules"
)

// releaseNoteClaims are the claims the v0.1.0 release notes must carry, with
// the generated document that backs each.
func releaseNoteClaims() map[string]string {
	return map[string]string{
		"CLM-scan-precision-baseline":   "doc:docs/release-notes/v0.1.0-precision.md#scan-v010-precision--pre-tuning-baseline",
		"CLM-scan-performance-measured": "doc:docs/release-notes/v0.1.0-performance.md#scan-v010-performance",
	}
}

// TestReleaseNotesCovered: the release notes are a scanned text with claim
// markers; the check over the real notes and the real register lists the
// precision and performance claims with their document backings and has no
// finding in the notes; a forbidden phrase added to the notes, or a marker
// without a row, is reported (NFR-0.14, SEC-1).
func TestReleaseNotesCovered(t *testing.T) {
	const notes = "docs/release-notes/v0.1.0.md"

	if scan, withMarkers := scanned(notes, "docs/claims.md"); !scan || !withMarkers {
		t.Fatalf("scanned(%s) = %v, %v; want true, true", notes, scan, withMarkers)
	}

	list := func(context.Context, string) ([]string, error) {
		return []string{notes, "docs/release-notes/v0.1.0-precision.md", "docs/release-notes/v0.1.0-performance.md"}, nil
	}

	var stdout, stderr bytes.Buffer

	run(context.Background(), []string{"-root", "../../.."}, &stdout, &stderr, list)

	if stderr.Len() > 0 {
		t.Fatalf("the check could not run: %s", stderr.String())
	}

	out := stdout.String()
	listed := map[string]string{}

	for _, line := range strings.Split(out, "\n") {
		var id, where, backing string
		if n, _ := fmt.Sscanf(line, "claim %s %s backed by %s", &id, &where, &backing); n == 3 && strings.HasPrefix(where, notes+":") {
			listed[id] = backing
		}
	}

	// The findings are read from the JSON form of the same run, so that a
	// change of the text layout cannot hide one. The register's other rows
	// have no marker in the three listed files and are reported against the
	// register; only findings in the notes or on the notes' rows count here.
	for _, f := range releaseNoteFindings(t, list) {
		if _, own := releaseNoteClaims()[f.ID]; own || f.File == notes {
			t.Errorf("finding for the release notes: %s", f)
		}
	}

	for id, backing := range releaseNoteClaims() {
		if listed[id] != backing {
			t.Errorf("%s: listed with backing %q, want %q\n%s", id, listed[id], backing, out)
		}

		if !backed("../../..", backing) {
			t.Errorf("%s: backing does not exist: %s", id, backing)
		}
	}

	text, err := os.ReadFile("../../../" + notes)
	if err != nil {
		t.Fatal(err)
	}

	words, err := parseWordList(wordList)
	if err != nil {
		t.Fatal(err)
	}

	if got := scanText(notes, string(text), words, true); len(got.findings) != 0 {
		t.Errorf("findings in the release notes: %v", got.findings)
	}

	sabotaged := string(text) + "\nThe scan is tamper-proof.\n"
	if got := scanText(notes, sabotaged, words, true); len(got.findings) == 0 {
		t.Error("a forbidden phrase added to the release notes was not reported")
	}

	reg := &register{path: "docs/claims.md", byID: map[string]*row{}}
	stray := scanText(notes, "<!-- claim: CLM-unregistered -->\nScan reads everything.\n", words, true)

	if got := crossCheck(options{root: "../../.."}, reg, stray.markers); len(got) == 0 || got[0].Code != "CLAIM001" {
		t.Errorf("a marker without a row in the release notes was not reported: %v", got)
	}
}

// releaseNoteFindings runs the check in its JSON format over the files list
// returns and decodes its findings; a run that cannot be decoded fails.
func releaseNoteFindings(t *testing.T, list lister) []finding {
	t.Helper()

	var stdout, stderr bytes.Buffer

	run(context.Background(), []string{"-root", "../../..", "-format", "json"}, &stdout, &stderr, list)

	var report struct {
		Check    string    `json:"check"`
		Findings []finding `json:"findings"`
	}

	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil || report.Check != "claims" {
		t.Fatalf("the JSON report could not be read: %v\n%s%s", err, stdout.String(), stderr.String())
	}

	return report.Findings
}

// TestReleaseNoteFindingsAreDecoded: a marker in the release notes whose text
// lacks the registered sentence (CLAIM004), and a marker of a row that does
// not list the notes (CLAIM002), reach the decoded findings of the notes.
func TestReleaseNoteFindingsAreDecoded(t *testing.T) {
	const notes = "docs/release-notes/v0.1.0.md"

	root := t.TempDir()
	register := "# Claims register\n\n" +
		"| Id | Claim (exact sentence as published) | Where it appears | Backing | Kind | Since | Status |\n" +
		"|---|---|---|---|---|---|---|\n" +
		"| CLM-test-alpha | Scan reads files. | " + notes + " | doc:docs/b.md | doc | S1 | active |\n" +
		"| CLM-test-beta | Scan writes nothing. | docs/b.md | doc:docs/b.md | doc | S1 | active |\n"
	files := map[string]string{
		"docs/claims.md":                        register,
		notes:                                   "<!-- claim: CLM-test-alpha -->\nScan reads everything.\n\n<!-- claim: CLM-test-beta -->\nScan writes nothing.\n",
		"docs/b.md":                             "<!-- claim: CLM-test-beta -->\nScan writes nothing.\n",
		"tools/repo-checks/claims/wordlist.txt": "tamper-proof\n",
		"testdata/required-tests.yaml":          "tests: []\n",
		"go.mod":                                goMod,
	}

	for name, text := range files {
		if err := os.MkdirAll(filepath.Join(root, filepath.Dir(name)), 0o750); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	list := func(context.Context, string) ([]string, error) { return []string{notes, "docs/b.md"}, nil }

	var stdout, stderr bytes.Buffer

	run(context.Background(), []string{"-root", root, "-format", "json"}, &stdout, &stderr, list)

	var report struct {
		Findings []finding `json:"findings"`
	}

	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("%v\n%s%s", err, stdout.String(), stderr.String())
	}

	got := map[string]bool{}

	for _, f := range report.Findings {
		if f.File == notes {
			got[f.Code+" "+f.ID] = true
		}
	}

	for _, want := range []string{"CLAIM004 CLM-test-alpha", "CLAIM002 CLM-test-beta"} {
		if !got[want] {
			t.Errorf("finding %s for the notes not decoded: %+v", want, report.Findings)
		}
	}
}

// TestReleaseNotesHoldEveryRule: the rule count the release notes state, and
// the output they give for counting the rules of "secruna rules list", equal
// the number of rules active in this build, and the precision table of the
// notes has one row per active rule (NFR-1.6).
func TestReleaseNotesHoldEveryRule(t *testing.T) {
	var cat rules.Catalogue

	set, err := cat.Rules()
	if err != nil || len(set) == 0 {
		t.Fatalf("catalogue: %d rules, %v", len(set), err)
	}

	text, err := os.ReadFile("../../../docs/release-notes/v0.1.0.md")
	if err != nil {
		t.Fatal(err)
	}

	notes := string(text)
	n := strconv.Itoa(len(set))

	for _, want := range []string{"The rule catalogue of Scan v0.1 has " + n + " rules.", "The command prints `" + n + "`."} {
		if !strings.Contains(notes, want) {
			t.Errorf("release notes lack %q", want)
		}
	}

	rows := map[string]string{}

	for _, line := range strings.Split(notes, "\n") {
		cells := strings.Split(line, "|")
		if len(cells) == 6 && strings.HasPrefix(strings.TrimSpace(cells[1]), "SCN-") {
			rows[strings.TrimSpace(cells[1])] = strings.TrimSpace(cells[4])
		}
	}

	for _, r := range set {
		confidence, ok := rows[r.ID]
		if !ok {
			t.Errorf("%s: no row in the precision table of the release notes", r.ID)
		} else if confidence != r.Confidence {
			t.Errorf("%s: precision table ships confidence %q, the catalogue %q", r.ID, confidence, r.Confidence)
		}
	}
}
