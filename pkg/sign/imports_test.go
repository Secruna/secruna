// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestImports backs the stated limits of the package comment: the non-test files of this package
// import only the standard library, pkg/canon, pkg/schema and pkg/sign/keysets, import no package
// that opens files, the network, the environment or a source of randomness, and never call
// time.Now.
func TestImports(t *testing.T) {
	t.Parallel()

	allowedModule := []string{
		"github.com/secruna/secruna/pkg/canon",
		"github.com/secruna/secruna/pkg/schema",
		"github.com/secruna/secruna/pkg/sign/keysets",
	}
	forbiddenStd := []string{"crypto/rand", "math/rand", "math/rand/v2", "net", "net/http", "os", "os/exec", "syscall"}

	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}

	fset := token.NewFileSet()
	checked := 0

	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}

		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}

		checked++

		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatal(err)
			}

			isStd := !strings.Contains(strings.SplitN(path, "/", 2)[0], ".")
			switch {
			case isStd && slices.Contains(forbiddenStd, path):
				t.Errorf("%s imports %s, which the package comment rules out", name, path)
			case !isStd && !slices.Contains(allowedModule, path):
				t.Errorf("%s imports %s, which the package comment does not list", name, path)
			}
		}

		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}

			if x, ok := sel.X.(*ast.Ident); ok && x.Name == "time" && sel.Sel.Name == "Now" {
				t.Errorf("%s: time.Now at %s; the package never reads the clock", name, fset.Position(sel.Pos()))
			}

			return true
		})
	}

	if checked == 0 {
		t.Fatal("no source file checked")
	}
}
