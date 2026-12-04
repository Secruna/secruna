// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claims

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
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

		if strings.HasPrefix(line, "CLAIM") {
			for id := range releaseNoteClaims() {
				if strings.Contains(line, notes) || strings.Contains(line, id) {
					t.Errorf("finding for the release notes: %s", line)
				}
			}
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
