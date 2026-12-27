// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package deps

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"github.com/secruna/secruna/tools/repo-checks/kit"
	"github.com/secruna/secruna/tools/repo-checks/licences"
)

// maxFile bounds every file that the check reads.
const maxFile = 16 << 20

var (
	errTooLarge    = errors.New("file larger than 16 MiB")
	errEmptyReport = errors.New("the go-licenses report lists no module")
)

// Env holds the clock and the proxy lookup of the cooling-off command.
type Env struct {
	Now      func() time.Time
	Lookup   Lookup
	Registry Lookup
}

type command func(ctx context.Context, args []string, out, errOut *kit.Printer, env Env) int

// Main runs one command of the check and returns its exit code. An unknown
// command, a missing input or an unreadable file is exit code 2.
func Main(ctx context.Context, args []string, stdout, stderr io.Writer, env Env) int {
	out, errOut := kit.NewPrinter(stdout), kit.NewPrinter(stderr)
	commands := map[string]command{
		"cooling-off": coolingOff, "drift": drift, "licences": licencesGate, "notices": notices, "scripts": scripts,
	}

	code := kit.ExitCannotRun

	if len(args) > 0 && commands[args[0]] != nil {
		code = commands[args[0]](ctx, args[1:], out, errOut, env)
	} else {
		errOut.Printf("deps: unknown command; known commands: cooling-off, drift, licences, notices, scripts\n")
	}

	if out.Err() != nil || errOut.Err() != nil {
		return kit.ExitInternal
	}

	return code
}

func coolingOff(ctx context.Context, args []string, out, errOut *kit.Printer, env Env) int {
	flags := flag.NewFlagSet("deps cooling-off", flag.ContinueOnError)
	kind := flags.String("kind", "go", "go (go.mod, module proxy) or pnpm (pnpm-lock.yaml, npm registry)")
	base := flags.String("base", "", "go.mod or pnpm-lock.yaml before the change")
	head := flags.String("head", "", "the same file after the change")
	labels := flags.String("labels", "", "the labels of the pull request as a JSON array of names; empty or null: none")

	parse, lookup := func(content []byte) ([]Module, error) {
		mod, err := ParseGoModFile(content)

		return mod.Built(), err
	}, env.Lookup

	err := flags.Parse(args)
	if *kind == "pnpm" {
		parse, lookup = LockPackages, env.Registry
	}

	var names []string
	if err == nil && strings.TrimSpace(*labels) != "" {
		err = json.Unmarshal([]byte(*labels), &names)
	}

	if err != nil || *kind != "go" && *kind != "pnpm" || *base == "" || *head == "" || env.Now == nil || lookup == nil {
		errOut.Printf("deps cooling-off: needs -kind go|pnpm, -base and -head, and -labels as a JSON array of strings\n")

		return kit.ExitCannotRun
	}

	var parsed [2][]Module

	for i, name := range []string{*base, *head} {
		content, err := readFile(name)
		if err == nil {
			parsed[i], err = parse(content)
		}

		if err != nil {
			errOut.Printf("deps cooling-off: %v\n", err)

			return kit.ExitCannotRun
		}
	}

	findings := CoolingOff(ctx, parsed[0], parsed[1], lookup, env.Now(), names)
	refused := 0

	for _, finding := range findings {
		note := ""
		if finding.Waived {
			note = " (waived by the label " + FixLabel + ")"
		} else {
			refused++
		}

		out.Printf("%q: %s%s\n", finding.Module.Path+"@"+finding.Module.Version, finding.Reason, note)
	}

	out.Printf("deps cooling-off: %s, %d refused, %d waived\n", *head, refused, len(findings)-refused)

	return violations(refused)
}

func drift(_ context.Context, args []string, out, errOut *kit.Printer, _ Env) int {
	if len(args) > 0 {
		errOut.Printf("deps drift: takes no arguments\n")

		return kit.ExitCannotRun
	}

	total := 0

	for _, pair := range [][3]string{{"go", "go.mod", "go.sum"}, {"pnpm", "integrations/azure-devops/package.json", "integrations/azure-devops/pnpm-lock.yaml"}} {
		manifest, err := readFile(pair[1])
		if err != nil {
			errOut.Printf("deps drift: %v\n", err)

			return kit.ExitCannotRun
		}

		lock, err := readFile(pair[2])
		if err != nil && (pair[0] != "go" || !errors.Is(err, os.ErrNotExist)) {
			errOut.Printf("deps drift: %v\n", err)

			return kit.ExitCannotRun
		}

		var problems []string
		if pair[0] == "go" {
			problems, err = DriftGo(manifest, lock)
		} else {
			problems, err = DriftPnpm(manifest, lock)
		}

		if err != nil {
			errOut.Printf("deps drift: %s: %v\n", pair[2], err)

			return kit.ExitCannotRun
		}

		for _, problem := range problems {
			out.Printf("%s: %s\n", pair[2], problem)
		}

		total += len(problems)
	}

	out.Printf("deps drift: 2 lock files checked, %d problems\n", total)

	return violations(total)
}

func scripts(ctx context.Context, args []string, out, errOut *kit.Printer, _ Env) int {
	if len(args) > 0 {
		errOut.Printf("deps scripts: takes no arguments\n")

		return kit.ExitCannotRun
	}

	files, err := kit.Files(ctx, ".")
	if err != nil {
		errOut.Printf("deps scripts: %v\n", err)

		return kit.ExitCannotRun
	}

	manifests, problems := 0, 0

	for _, name := range files {
		if path.Base(name) != "package.json" {
			continue
		}

		// The file name is data: errors that hold it are quoted as a whole.
		content, err := readFile(name)
		if err != nil {
			errOut.Printf("deps scripts: %q\n", err.Error())

			return kit.ExitCannotRun
		}

		found, err := InstallScripts(content)
		if err != nil {
			errOut.Printf("deps scripts: %q: %v\n", name, err)

			return kit.ExitCannotRun
		}

		manifests++

		for _, script := range found {
			out.Printf("%q: install script or build allow-list %q is not allowed (sdl.md §4)\n", name, script)
		}

		problems += len(found)
	}

	for _, missing := range MissingSettings(readFile) {
		out.Printf("%s\n", missing)

		problems++
	}

	if manifests == 0 {
		errOut.Printf("deps scripts: no package.json found: the check did not run\n")

		return kit.ExitCannotRun
	}

	out.Printf("deps scripts: %d package.json files, %d problems\n", manifests, problems)

	return violations(problems)
}

// repeated parses args with the flags -out and -pnpm and a repeatable -go.
func repeated(name string, args []string) (goFiles []string, pnpm, target string, err error) {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.Func("go", "a Go input; repeat for each module", func(v string) error {
		goFiles = append(goFiles, v)

		return nil
	})
	flags.StringVar(&pnpm, "pnpm", "", "the pnpm-lock.yaml of the Azure DevOps extension")
	flags.StringVar(&target, "out", "", "the notices file to write")

	err = flags.Parse(args)

	return goFiles, pnpm, target, err
}

// licencesGate checks the go-licenses reports of the Go modules against the
// allow-list of the scope "shipped" (tech-stack.md §2.6).
func licencesGate(_ context.Context, args []string, out, errOut *kit.Printer, _ Env) int {
	reports, pnpm, target, err := repeated("deps licences", args)
	if err != nil || len(reports) == 0 || pnpm != "" || target != "" {
		errOut.Printf("deps licences: needs -go <go-licenses report> (once per module)\n")

		return kit.ExitCannotRun
	}

	policy, err := licences.Load(licences.ScopeShipped)
	if err != nil || len(policy.Allowed) == 0 {
		errOut.Printf("deps licences: no allow-list for the scope shipped\n")

		return kit.ExitCannotRun
	}

	var modules []Component

	for _, report := range reports {
		content, err := readFile(report)

		var list []Component
		if err == nil {
			list, err = ParseGoReport(content)
		}

		// Every module has third-party dependencies: no row means that go-licenses did not see them.
		if err == nil && len(list) == 0 {
			err = fmt.Errorf("%s: %w", report, errEmptyReport)
		}

		if err != nil {
			errOut.Printf("deps licences: %v\n", err)

			return kit.ExitCannotRun
		}

		modules = append(modules, list...)
	}

	offences := LicenceOffences(modules, policy)
	for _, offence := range offences {
		out.Printf("%s\n", offence)
	}

	out.Printf("deps licences: %d Go modules, %d with a licence outside the scope shipped\n", len(modules), len(offences))

	return violations(len(offences))
}

// notices writes the third-party Go modules that the go.mod files build with
// (the target of a replace directive, not the replaced module) and the
// production packages of the pnpm lock file to the notices file.
func notices(_ context.Context, args []string, out, errOut *kit.Printer, _ Env) int {
	goMods, pnpm, target, err := repeated("deps notices", args)
	if err != nil || len(goMods) == 0 || pnpm == "" || target == "" {
		errOut.Printf("deps notices: needs -go <go.mod> (once per module), -pnpm <pnpm-lock.yaml> and -out\n")

		return kit.ExitCannotRun
	}

	var goModules, pnpmPackages []Component

	for _, name := range append(goMods, pnpm) {
		content, err := readFile(name)

		var mod GoMod

		switch {
		case err != nil:
		case name == pnpm:
			pnpmPackages, err = PnpmProduction(content)
		default:
			mod, err = ParseGoModFile(content)
			for _, m := range mod.Built() {
				if m.Path != "github.com/secruna/secruna" && !strings.HasPrefix(m.Path, "github.com/secruna/secruna/") {
					goModules = append(goModules, Component{Name: m.Path, Version: m.Version})
				}
			}
		}

		if err != nil {
			errOut.Printf("deps notices: %v\n", err)

			return kit.ExitCannotRun
		}
	}

	if goModules, err = sorted(goModules); err == nil {
		err = os.WriteFile(target, Notices(goModules, pnpmPackages), 0o600)
	}

	if err != nil {
		errOut.Printf("deps notices: %v\n", err)

		return kit.ExitCannotRun
	}

	out.Printf("deps notices: %d Go modules, %d npm packages, written to %s\n", len(goModules), len(pnpmPackages), target)

	return kit.ExitClean
}

func violations(n int) int {
	if n > 0 {
		return kit.ExitViolation
	}

	return kit.ExitClean
}

func readFile(name string) ([]byte, error) {
	file, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	content, err := io.ReadAll(io.LimitReader(file, maxFile+1))
	if err = errors.Join(err, file.Close()); err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}

	if len(content) > maxFile {
		return nil, fmt.Errorf("read %s: %w", name, errTooLarge)
	}

	return content, nil
}
