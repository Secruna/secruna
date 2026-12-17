// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package managed

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const module = "github.com/secruna/secruna"

// reachable returns every package of this module that pkg imports directly or through other packages of the module,
// test files excluded and files of every platform included.
func reachable(t *testing.T, root, pkg string) []string {
	t.Helper()
	seen := map[string]bool{}
	queue := []string{pkg}
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		if seen[p] {
			continue
		}
		seen[p] = true
		files, err := filepath.Glob(filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(p, module+"/")), "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("package %s has no Go files", p)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
			if err != nil {
				t.Fatal(err)
			}
			for _, spec := range f.Imports {
				path, _ := strconv.Unquote(spec.Path.Value)
				if strings.HasPrefix(path, module+"/") {
					queue = append(queue, path)
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// TestHookDoesNotImportManaged: the Guard hook never reaches the managed configuration, so it never reads the
// enrolment token and enrols nothing on the decision path. The control is that the walk finds a package the hook does
// import.
func TestHookDoesNotImportManaged(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(wd, "..", "..")
	deps := reachable(t, root, module+"/internal/guard/hook")
	if !slices.Contains(deps, module+"/internal/guard/eventlog") {
		t.Fatalf("control: the walk does not find the event log the hook imports: %v", deps)
	}
	if slices.Contains(deps, module+"/internal/managed") {
		t.Errorf("the hook reaches internal/managed: %v", deps)
	}
	// The other direction: the managed reader needs nothing of the hook, Guard or the device client.
	for _, p := range reachable(t, root, module+"/internal/managed") {
		if p != module+"/internal/managed" {
			t.Errorf("internal/managed imports %s", p)
		}
	}
}
