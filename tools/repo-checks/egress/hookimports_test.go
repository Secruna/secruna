// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/kit"
	"github.com/secruna/secruna/tools/repo-checks/structure"
)

// The static half of NFR-3.2, next to its runtime half in this package: rule R4 of the structure check that make
// lint runs, on a copy of the real tree. import _ "net/http" added to the package of this module that the Guard hook
// reaches through the most imports fails the check with an R4 line naming the chain from the hook to that package.
// The same copy without the import is the control: R4 holds there.
func TestR4NetHTTPReachableFromTheHookFailsTheStructureCheck(t *testing.T) {
	t.Parallel()

	tree := trackedCopy(t)
	target, name := deepestFromHook(t, tree)

	code, out := structureCheck(t, tree)
	if !hasPrefixLine(out, "R4: ok, ") {
		t.Fatalf("control: R4 does not hold on the unchanged copy (exit %d):\n%s", code, out)
	}

	probe := filepath.Join(tree, filepath.FromSlash(strings.TrimPrefix(target, rootModule+"/")), "zz_r4_probe.go")
	if err := os.WriteFile(probe, []byte("package "+name+"\n\nimport _ \"net/http\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out = structureCheck(t, tree)
	if code != kit.ExitViolation || !hasPrefixLine(out, "R4: "+rootModule+"/internal/guard/hook -> ") ||
		!strings.Contains(out, " -> "+target+" -> net/http on ") || !hasPrefixLine(out, "R4: FAIL, ") {
		t.Errorf("import _ \"net/http\" in %s: exit %d, want 1 and an R4 line naming the chain:\n%s", target, code, out)
	}

	for line := range strings.Lines(out) {
		if strings.HasPrefix(line, "R4: ") {
			t.Logf("make lint structure, exit %d: %s", code, strings.TrimSpace(line))
		}
	}
}

const rootModule = "github.com/secruna/secruna"

// trackedCopy copies the files that git tracks in the work tree to a new directory and returns it.
func trackedCopy(t *testing.T) string {
	t.Helper()

	const workTree = "../../.."

	cmd := exec.CommandContext(t.Context(), "git", "ls-files", "-z")
	cmd.Dir = workTree

	list, err := cmd.Output()
	if err != nil {
		t.Fatalf("git ls-files: %v", err)
	}

	dir := t.TempDir()

	copied, err := os.OpenRoot(dir) // a tracked path cannot leave the copy
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = copied.Close() }()

	for _, file := range strings.Split(strings.TrimSuffix(string(list), "\x00"), "\x00") {
		data, err := os.ReadFile(filepath.Join(workTree, filepath.FromSlash(file)))
		if errors.Is(err, os.ErrNotExist) {
			continue // deleted in the work tree, not yet in the index
		}

		if err != nil {
			t.Fatal(err)
		}

		dest := filepath.FromSlash(file)
		if err := copied.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			t.Fatal(err)
		}

		if err := copied.WriteFile(dest, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Rule R10 lists the tracked files with git, so the copy is a repository with every file staged.
	for _, args := range [][]string{{"init", "-q"}, {"add", "-A"}} {
		git := exec.CommandContext(t.Context(), "git", args...)
		git.Dir = dir

		if out, err := git.CombinedOutput(); err != nil {
			t.Fatalf("git %s: %v\n%s", args[0], err, out)
		}
	}

	return dir
}

// deepestFromHook returns the non-test package of this module that internal/guard/hook reaches through the most
// imports (the first in order on a tie), and its package name.
func deepestFromHook(t *testing.T, tree string) (path, name string) {
	t.Helper()

	format := "{{.ImportPath}} {{.Name}} {{.Standard}} {{join .Imports \",\"}}"
	cmd := exec.CommandContext(t.Context(), "go", "list", "-deps", "-f", format, "./internal/guard/hook")
	cmd.Dir = tree
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOPROXY=off", "GOFLAGS=-mod=readonly")

	listed, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}

	imports, names := map[string][]string{}, map[string]string{}

	for line := range strings.Lines(string(listed)) {
		f := strings.Fields(line)
		if len(f) >= 3 && f[2] == "false" && strings.HasPrefix(f[0], rootModule+"/") {
			names[f[0]] = f[1]
			if len(f) == 4 {
				imports[f[0]] = strings.Split(f[3], ",")
			}
		}
	}

	hook := rootModule + "/internal/guard/hook"
	depth, queue := map[string]int{hook: 0}, []string{hook}

	for ; len(queue) > 0; queue = queue[1:] {
		for _, to := range imports[queue[0]] {
			if _, seen := depth[to]; !seen && names[to] != "" {
				depth[to], queue = depth[queue[0]]+1, append(queue, to)
			}
		}
	}

	for _, p := range slices.Sorted(maps.Keys(depth)) {
		if path == "" || depth[p] > depth[path] {
			path = p
		}
	}

	if depth[path] < 2 {
		t.Fatalf("the hook reaches no package of this module through another one: %v", depth)
	}

	return path, names[path]
}

// structureCheck runs the structure check of make lint on tree, with a generator that changes nothing.
func structureCheck(t *testing.T, tree string) (int, string) {
	t.Helper()

	var out bytes.Buffer

	code := structure.Run(t.Context(), tree, func(context.Context, string, string) error { return nil }, &out, &out)

	return code, out.String()
}

// hasPrefixLine reports whether a line of out starts with prefix.
func hasPrefixLine(out, prefix string) bool {
	for line := range strings.Lines(out) {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}

	return false
}
