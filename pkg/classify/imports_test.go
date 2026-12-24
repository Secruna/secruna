// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestImportsNoModulePackage backs the import direction of the package comment: the non-test
// files, whatever their build constraints, import no package of this repository. pkg/action
// imports this package, and Scan uses it without pkg/action.
func TestImportsNoModulePackage(t *testing.T) {
	t.Parallel()

	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}

	checked := 0

	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}

		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}

		checked++

		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatal(err)
			}

			if strings.HasPrefix(path+"/", "github.com/secruna/") {
				t.Errorf("%s imports %s; this package imports no package of the repository", name, path)
			}
		}
	}

	if checked == 0 {
		t.Fatal("no source file checked")
	}
}
