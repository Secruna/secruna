// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || linux

package scandocs

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestReleaseNoteLink: the automatic-upload link of the Scan guide leads to the changelog section that has the
// entry. A release moves the entry out of "Unreleased", so a link to that heading loses it.
func TestReleaseNoteLink(t *testing.T) {
	read := func(name string) string {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	link := regexp.MustCompile(`\[automatic-upload release note\]\(\.\./\.\./CHANGELOG\.md#([^)]+)\)`).FindStringSubmatch(read("README.md"))
	if link == nil {
		t.Fatal("README.md has no link to the automatic-upload release note")
	}
	const entry = "<!-- claim: CLM-scan-enrolled-upload -->"
	for _, section := range strings.Split(read("../../CHANGELOG.md"), "\n## ")[1:] {
		heading, body, _ := strings.Cut(section, "\n")
		if slices.Equal(headingAnchors("## "+heading), link[1:]) {
			if !strings.Contains(body, entry) {
				t.Errorf("CHANGELOG.md#%s has no entry with %s", link[1], entry)
			}
			return
		}
	}
	t.Errorf("CHANGELOG.md has no section #%s", link[1])
}
