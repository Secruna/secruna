// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"regexp"
	"testing"
)

// designSection matches the paragraph of a package comment that names the governing document:
// "Design notes (private): " and, in the same paragraph, a document name with a section
// ("conventions §4.1") or a part ("policy-language Part C").
var designSection = regexp.MustCompile(`(?m)^Design notes \(private\): (?:.+\n)*?.*\b[a-z]+(?:-[a-z]+)* (?:§\d|Part [A-Z]\b)`)

// TestPackageDocsNameDesign: the package comment of every package under pkg/ names the document
// section that governs it.
func TestPackageDocsNameDesign(t *testing.T) {
	t.Parallel()

	pkg := os.DirFS("..")
	checked := map[string]bool{}

	err := fs.WalkDir(pkg, ".", func(name string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && d.Name() == "testdata":
			return fs.SkipDir
		case d.Name() != "doc.go":
			return nil
		}

		src, err := fs.ReadFile(pkg, name)
		if err != nil {
			return err
		}

		f, err := parser.ParseFile(token.NewFileSet(), name, src, parser.ParseComments|parser.PackageClauseOnly)
		if err != nil {
			return err
		}

		checked[path.Dir(name)] = true

		if !designSection.MatchString(f.Doc.Text()) {
			t.Errorf("pkg/%s: the package comment has no \"Design notes (private):\" paragraph with a document section", name)
		}

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, p := range []string{"action", "chain", "classify", "event", "policy", "secrets", "sign"} {
		if !checked[p] {
			t.Errorf("pkg/%s/doc.go was not checked", p)
		}
	}
}

// TestDesignSectionPattern: a package comment without a section, or with one outside the design
// paragraph, does not match.
func TestDesignSectionPattern(t *testing.T) {
	t.Parallel()

	for text, want := range map[string]bool{
		"Package a.\n\nDesign notes (private): conventions §4.1; ADR 0005.\n":        true,
		"Package a.\n\nDesign notes (private): ADR 0012;\npolicy-language Part C.\n": true,
		"Package a.\n": false,
		"Package a implements conventions §4.1.\n":                           false,
		"Package a.\n\nDesign notes (private): ADR 0012.\n":                  false,
		"Package a.\n\nDesign notes (private): none.\n\nconventions §4.1.\n": false,
	} {
		if got := designSection.MatchString(text); got != want {
			t.Errorf("match of %q = %v, want %v", text, got, want)
		}
	}
}
