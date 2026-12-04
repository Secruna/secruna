// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package docs

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

func TestLocalDocumentationLinks(t *testing.T) {
	files, err := kit.Files(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, name := range files {
		if !strings.HasSuffix(name, ".md") || strings.Contains(name, "/testdata/") || strings.HasPrefix(name, "testdata/") {
			continue
		}
		if strings.Contains(name, "/") && !strings.HasPrefix(name, "docs/") && filepath.Base(name) != "README.md" {
			continue
		}
		file := filepath.Join(root, filepath.FromSlash(name))
		content, err := os.ReadFile(file)
		if os.IsNotExist(err) {
			continue
		} // Tracked deletions remain in git's listing until committed.
		if err != nil {
			t.Fatal(err)
		}
		checked++
		for _, target := range localLinks(string(content)) {
			if _, err := os.Stat(filepath.Join(filepath.Dir(file), filepath.FromSlash(target))); err != nil {
				t.Errorf("%s: missing link target %s: %v", name, target, err)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no documentation checked")
	}
	t.Logf("checked local links in %d documents", checked)
}

func TestLocalLinkExtraction(t *testing.T) {
	text := "[missing](missing.md#heading) [web](https://example.com) [anchor](#top)\n[reference]: ../README.md\n"
	if got := strings.Join(localLinks(text), ","); got != "missing.md,../README.md" {
		t.Fatalf("local links = %q", got)
	}
}

// localLinks reads inline and reference-style Markdown destinations; fragments and remote URLs are out of scope.
func localLinks(content string) []string {
	inline := regexp.MustCompile(`\[[^\]\n]+\]\(([^\s)]+)(?:\s+"[^"]*")?\)`)
	reference := regexp.MustCompile(`(?m)^\[[^\]\n]+\]:\s+(\S+)`)
	var paths []string
	for _, pattern := range []*regexp.Regexp{inline, reference} {
		for _, match := range pattern.FindAllStringSubmatch(content, -1) {
			target, _, _ := strings.Cut(strings.Trim(match[1], "<>"), "#")
			if target != "" && !strings.Contains(target, ":") {
				paths = append(paths, target)
			}
		}
	}
	return paths
}
