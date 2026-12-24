// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"bytes"
	"context"
	"errors"
	"go/build/constraint"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/kit"
	"github.com/secruna/secruna/tools/repo-checks/structure"
)

// The static half of NFR-3.2, next to its runtime half in this package: rule R4 of the structure check that make
// lint runs, on a copy of the real packages that the Guard hook reaches. import _ "net/http" added to the one it
// reaches through the most imports fails the check with an R4 line naming the chain from the hook to that package.
// The same copy without the import is the control: R4 holds there.
func TestR4NetHTTPReachableFromTheHookFailsTheStructureCheck(t *testing.T) {
	t.Parallel()

	tree := hookTree(t)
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

// The label-gate test of the self-scan check is built only with its own tag. The structure check must load that tag:
// a file in no import graph stops it before any rule is checked. The build constraint is read from the real file, so
// renaming the tag on one side only fails. Control: the same file with a tag that the check does not know is refused.
func TestStructureCheckLoadsTheLabelGateTag(t *testing.T) {
	t.Parallel()

	source, err := os.ReadFile("../selfscan/label_gate_test.go")
	if err != nil {
		t.Fatal(err)
	}

	var gate string

	for line := range strings.Lines(string(source)) {
		if constraint.IsGoBuild(line) {
			gate = strings.TrimSpace(line)

			break
		}
	}

	if gate != "//go:build selfscanlabel" {
		t.Fatalf("build constraint of the label-gate test %q, want the tag selfscanlabel", gate)
	}

	const refusal = "in no import graph"

	for _, tc := range []struct {
		name, constraint string
		refused          bool
	}{
		{"label gate", gate, false},
		{"unknown tag", "//go:build selfscanother", true},
	} {
		code, out := structureCheck(t, r5Fixture(t, map[string]string{
			"internal/scan/introspect/label_gate_test.go": tc.constraint + "\n\npackage introspect\n",
		}))
		if refused := code == kit.ExitCannotRun && strings.Contains(out, refusal); refused != tc.refused {
			t.Errorf("%s: exit %d, refused as unbuilt %t, want %t:\n%s", tc.name, code, refused, tc.refused, out)
		}

		if !tc.refused && !hasPrefixLine(out, "R4: ok, ") {
			t.Errorf("%s: no rule was checked (exit %d):\n%s", tc.name, code, out)
		}
	}
}

// The hookleak fixture has a build tag of its own, so the tag of the scan leak never builds it.
func TestHookleakHasItsOwnBuildTag(t *testing.T) {
	t.Parallel()

	source, err := os.ReadFile("testdata/hookleak/main.go")
	if err != nil {
		t.Fatal(err)
	}

	line, _, _ := strings.Cut(string(source), "\n")

	expr, err := constraint.Parse(line)
	if err != nil {
		t.Fatalf("hookleak starts without a build constraint: %v", err)
	}

	for tag, built := range map[string]bool{"hookleak": true, "egressleak": false, "": false} {
		if got := expr.Eval(func(name string) bool { return name == tag }); got != built {
			t.Errorf("hookleak built with tag %q: %t, want %t", tag, got, built)
		}
	}
}

const rootModule = "github.com/secruna/secruna"

// hookTree copies to a new directory what the structure check needs to judge the hook: go.mod, go.sum, the Makefile and,
// for each platform the check loads, the non-test files of every package of this module that internal/guard/hook
// reaches, with the files they embed. The rest of the tree cannot change what the hook reaches; make lint checks it.
func hookTree(t *testing.T) string {
	t.Helper()

	const workTree = "../../.."

	files := []string{"go.mod", "go.sum", "Makefile"}
	format := `{{$p := .ImportPath}}{{range .GoFiles}}{{$p}}/{{.}}{{"\n"}}{{end}}{{range .EmbedFiles}}{{$p}}/{{.}}{{"\n"}}{{end}}`

	for _, platform := range []string{runtime.GOOS + "/" + runtime.GOARCH, "darwin/arm64", "linux/amd64", "windows/amd64"} {
		goos, goarch, _ := strings.Cut(platform, "/")
		cmd := exec.CommandContext(t.Context(), "go", "list", "-deps", "-f", format, "./internal/guard/hook")
		cmd.Dir = workTree
		cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0", "GOWORK=off", "GOPROXY=off", "GOFLAGS=-mod=readonly")

		listed, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list on %s: %v", platform, err)
		}

		for line := range strings.Lines(string(listed)) {
			if file, ok := strings.CutPrefix(strings.TrimSpace(line), rootModule+"/"); ok {
				files = append(files, file)
			}
		}
	}

	dir := t.TempDir()

	copied, err := os.OpenRoot(dir) // a listed path cannot leave the copy
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = copied.Close() }()

	for _, file := range slices.Compact(slices.Sorted(slices.Values(files))) {
		name := filepath.FromSlash(file)

		data, err := os.ReadFile(filepath.Join(workTree, name))
		if err := errors.Join(err, copied.MkdirAll(filepath.Dir(name), 0o700), copied.WriteFile(name, data, 0o600)); err != nil {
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
