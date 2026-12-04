// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package fuzzlist

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

const (
	nightlyWorkflow = ".github/workflows/fuzz-nightly.yml"
	ciWorkflow      = ".github/workflows/ci.yml"
	smokeJob        = "fuzz-smoke"
)

var errCannotRun = errors.New("cannot run")

// Smoke returns the targets of scan-engine.md §13.4 that the job fuzz-smoke
// runs on every push and pull request.
func Smoke() []string {
	return []string{
		"FuzzJSONC", "FuzzClaudeJSON", "FuzzTOML", "FuzzYAMLWorkflow", "FuzzFrontMatter", "FuzzShell",
		"FuzzLines", "FuzzGitIndex", "FuzzLooseObject", "FuzzGHAExpression", "FuzzMCPID", "FuzzRuleFile",
	}
}

// skipped returns the directory names that hold no scheduled test source.
func skipped() []string {
	return []string{".git", ".cache", "testdata", "node_modules", "vendor", "bin", "dist"}
}

// target is one fuzz function: its package directory as "./dir" and its name.
type target struct{ pkg, name string }

func (t target) String() string { return t.pkg + " " + t.name }

type source struct {
	target
	systems []string
}

type scheduled struct {
	target
	runner string
}

// Main runs the check over the repository at -root and returns its exit code.
func Main(_ context.Context, args []string, stdout, stderr io.Writer) int {
	errOut := kit.NewPrinter(stderr)
	flags := flag.NewFlagSet("fuzzlist", flag.ContinueOnError)
	flags.SetOutput(stderr)

	root := flags.String("root", ".", "repository root")
	if err := flags.Parse(args); err != nil {
		return kit.ExitCannotRun
	}

	if flags.NArg() > 0 {
		errOut.Printf("fuzzlist: unexpected argument %q\n", flags.Arg(0))

		return kit.ExitCannotRun
	}

	sources, err := fuzzFunctions(*root)
	if err == nil {
		var problems []string

		problems, err = compare(*root, sources, Smoke())
		if err == nil {
			out := kit.NewPrinter(stdout)
			for _, p := range problems {
				out.Printf("fuzzlist: %s\n", p)
			}

			out.Printf("fuzzlist: %d fuzz functions, %d problems\n", len(sources), len(problems))

			switch {
			case out.Err() != nil:
				return kit.ExitInternal
			case len(problems) > 0:
				return kit.ExitViolation
			default:
				return kit.ExitClean
			}
		}
	}

	errOut.Printf("fuzzlist: %v\n", err)

	return kit.ExitCannotRun
}

// check returns the problems of the repository at root with the smoke list
// required.
func check(root string, required []string) ([]string, error) {
	sources, err := fuzzFunctions(root)
	if err != nil {
		return nil, err
	}

	return compare(root, sources, required)
}

func compare(root string, sources []source, required []string) ([]string, error) {
	nightly, err := matrix(root, nightlyWorkflow, "")
	if err != nil {
		return nil, err
	}

	smoke, err := matrix(root, ciWorkflow, smokeJob)
	if err != nil {
		return nil, err
	}

	var problems []string

	for _, s := range sources {
		if !slices.ContainsFunc(nightly, func(n scheduled) bool { return n.target == s.target }) {
			problems = append(problems, s.String()+": a fuzz function that the matrix of "+nightlyWorkflow+" does not name")
		} else if !slices.ContainsFunc(nightly, func(n scheduled) bool {
			return n.target == s.target && slices.Contains(s.systems, runnerSystem(n.runner))
		}) {
			problems = append(problems, s.String()+": no compatible nightly runner for source build constraints")
		}
	}

	for _, n := range nightly {
		index := slices.IndexFunc(sources, func(s source) bool { return s.target == n.target })
		if index < 0 {
			problems = append(problems, n.String()+": "+nightlyWorkflow+" names a fuzz function that does not exist")
			continue
		}
		system := runnerSystem(n.runner)
		if system == "" {
			problems = append(problems, n.String()+": unknown runner "+n.runner)
		} else if !slices.ContainsFunc(sources, func(s source) bool {
			return s.target == n.target && slices.Contains(s.systems, system)
		}) {
			problems = append(problems, n.String()+": incompatible runner "+n.runner)
		}
	}

	for _, n := range smoke {
		if !slices.ContainsFunc(sources, func(s source) bool { return s.target == n.target }) {
			problems = append(problems, n.String()+": "+ciWorkflow+" job "+smokeJob+" names a fuzz function that does not exist")
		}
	}

	for _, name := range required {
		if !slices.ContainsFunc(smoke, func(t scheduled) bool { return t.name == name }) {
			problems = append(problems, name+": a required target that "+ciWorkflow+" job "+smokeJob+" does not name")
		}
	}

	return problems, nil
}

// fuzzFunctions lists the fuzz functions of the test files under root that
// build for linux/amd64, darwin/arm64 or windows/amd64 without custom tags.
// A fuzz function outside all three contexts is an error, never an exclusion.
func fuzzFunctions(root string) ([]source, error) {
	var found []source

	err := filepath.WalkDir(root, func(file string, entry fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case entry.IsDir() && file != root && slices.Contains(skipped(), entry.Name()):
			return filepath.SkipDir
		case entry.IsDir() || !strings.HasSuffix(entry.Name(), "_test.go"):
			return nil
		}

		dir := filepath.Dir(file)
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.SkipObjectResolution)
		if err != nil {
			return fmt.Errorf("parse %s: %w", entry.Name(), err)
		}

		rel, err := filepath.Rel(root, dir)
		if err != nil {
			return err
		}

		pkg := "./" + path.Clean(filepath.ToSlash(rel))

		for _, decl := range parsed.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && isFuzzName(fn.Name.Name) {
				systems, err := buildSystems(dir, entry.Name())
				if err != nil {
					return err
				}
				if len(systems) == 0 {
					return fmt.Errorf("%s %s: no supported build context", pkg, fn.Name.Name)
				}
				found = append(found, source{target: target{pkg: pkg, name: fn.Name.Name}, systems: systems})
			}
		}

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("%w: list the fuzz functions: %w", errCannotRun, err)
	}

	if len(found) == 0 {
		return nil, fmt.Errorf("%w: no fuzz function found under %s", errCannotRun, root)
	}

	slices.SortFunc(found, func(a, b source) int { return strings.Compare(a.String(), b.String()) })

	return found, nil
}

// buildSystems evaluates filename suffixes and build expressions independently
// of the host running the check.
func buildSystems(dir, file string) ([]string, error) {
	var systems []string
	for _, system := range []struct{ os, arch string }{
		{"linux", "amd64"}, {"darwin", "arm64"}, {"windows", "amd64"},
	} {
		ctx := build.Default
		ctx.GOOS, ctx.GOARCH, ctx.BuildTags = system.os, system.arch, nil
		ctx.CgoEnabled = false
		matches, err := ctx.MatchFile(dir, file)
		if err != nil {
			return nil, fmt.Errorf("match %s: %w", file, err)
		}
		if matches {
			systems = append(systems, system.os)
		}
	}
	return systems, nil
}

// Only pinned runner labels with a known build context can satisfy a target.
func runnerSystem(runner string) string {
	switch runner {
	case "ubuntu-24.04":
		return "linux"
	case "macos-15":
		return "darwin"
	case "windows-2025":
		return "windows"
	default:
		return ""
	}
}

// isFuzzName is the rule of go test: Fuzz followed by nothing or by a
// character that is not a lower-case letter.
func isFuzzName(name string) bool {
	rest, ok := strings.CutPrefix(name, "Fuzz")
	if !ok {
		return false
	}

	r, _ := utf8.DecodeRuneInString(rest)

	return rest == "" || !unicode.IsLower(r)
}

// workflow is the part of a workflow file the check reads.
type workflow struct {
	Jobs map[string]struct {
		RunsOn   string `yaml:"runs-on"`
		Strategy struct {
			Matrix struct {
				Include []struct {
					Target  string `yaml:"target"`
					Package string `yaml:"package"`
					Runner  string `yaml:"runner"`
				} `yaml:"include"`
			} `yaml:"matrix"`
		} `yaml:"strategy"`
	} `yaml:"jobs"`
}

// matrix returns the matrix entries with a target of one job of a workflow,
// or of every job when job is empty. No entry cannot run.
func matrix(root, file, job string) ([]scheduled, error) {
	content, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(file)))
	if err != nil {
		return nil, fmt.Errorf("%w: read %s: %w", errCannotRun, file, err)
	}

	var w workflow
	if err := yaml.Unmarshal(content, &w); err != nil {
		return nil, fmt.Errorf("%w: %s does not parse as a workflow", errCannotRun, file)
	}

	var entries []scheduled

	for id, j := range w.Jobs {
		if job != "" && id != job {
			continue
		}

		for _, e := range j.Strategy.Matrix.Include {
			if e.Target != "" {
				runner := j.RunsOn
				if runner == "${{ matrix.runner }}" {
					runner = e.Runner
				}
				entries = append(entries, scheduled{target: target{pkg: e.Package, name: e.Target}, runner: runner})
			}
		}
	}

	if len(entries) == 0 {
		where := file
		if job != "" {
			where += " job " + job
		}

		return nil, fmt.Errorf("%w: %s has no matrix entry with a target", errCannotRun, where)
	}

	slices.SortFunc(entries, func(a, b scheduled) int {
		return strings.Compare(a.String()+" "+a.runner, b.String()+" "+b.runner)
	})

	return entries, nil
}
