// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package licences

import (
	"context"
	_ "embed" // The allow-list is data, embedded so that the check has one source.
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// Scopes of the allow-list.
const (
	ScopeShipped = "shipped"
	ScopeTools   = "tools"
)

//go:embed allowlist.txt
var allowlist string

var (
	errUnknownScope = errors.New("unknown scope")
	errNoPackages   = errors.New("the report lists no package: the check did not run")
)

// exemptKeyword starts an allow-list line that exempts one package, by name,
// in the scope "tools".
const exemptKeyword = "tools-exempt-package"

// pinnedKeyword starts an allow-list line that exempts one package in every
// scope, but only under the exact licence string the report gives it, so a
// licence change of that package is an offence again.
const pinnedKeyword = "exempt-package-licence"

// Policy is the allow-list of one scope.
type Policy struct {
	// Allowed holds the licence identifiers of the scope, sorted.
	Allowed []string
	// Exempt holds the names of packages that are not judged by their
	// licence string. Only the scope "tools" has exemptions.
	Exempt []string
	// Pinned exempts a named package only under the exact licence string of the
	// report (exempt-package-licence lines; every scope).
	Pinned []Offence
	// GoModules allows a licence only for a named Go module and its submodules.
	// It does not affect Allowed, Exempt, or the web report evaluator.
	GoModules []ModuleLicence
}

// ModuleLicence is a module-scoped exception to the shipped Go licence list.
type ModuleLicence struct{ Module, Licence string }

// Load returns the policy of a scope. The scope "tools" includes every
// identifier of the scope "shipped".
func Load(scope string) (Policy, error) {
	if scope != ScopeShipped && scope != ScopeTools {
		return Policy{}, fmt.Errorf("%w: %q", errUnknownScope, scope)
	}

	var policy Policy

	for _, line := range strings.Split(allowlist, "\n") {
		fields := strings.Fields(strings.SplitN(line, "#", 2)[0])
		if len(fields) >= 3 && fields[0] == pinnedKeyword {
			policy.Pinned = append(policy.Pinned, Offence{Package: fields[1], Licence: strings.Join(fields[2:], " ")})

			continue
		}

		if len(fields) == 3 && fields[0] == "go-module" {
			policy.GoModules = append(policy.GoModules, ModuleLicence{Module: fields[1], Licence: fields[2]})

			continue
		}

		if len(fields) != 2 {
			continue
		}

		switch {
		case fields[0] == ScopeShipped || fields[0] == scope:
			policy.Allowed = append(policy.Allowed, fields[1])
		case fields[0] == exemptKeyword && scope == ScopeTools:
			policy.Exempt = append(policy.Exempt, fields[1])
		}
	}

	sort.Strings(policy.Allowed)
	sort.Strings(policy.Exempt)

	return policy, nil
}

// Allowed returns the licence identifiers of a scope.
func Allowed(scope string) ([]string, error) {
	policy, err := Load(scope)

	return policy.Allowed, err
}

// Offence is a package together with a licence that the scope does not allow.
type Offence struct {
	Licence string
	Package string
}

// Evaluate reads a pnpm licence report (a JSON object from licence identifier
// to a list of packages) and returns the number of packages, the offences,
// and the packages that would be offences but are exempt by name. A report
// without any package is an error: an empty report proves nothing.
func Evaluate(report []byte, policy Policy) (packages int, offences, exempted []Offence, err error) {
	var byLicence map[string][]struct {
		Name string `json:"name"`
	}

	if err := json.Unmarshal(report, &byLicence); err != nil {
		return 0, nil, nil, fmt.Errorf("parse the licence report: %w", err)
	}

	for licence, list := range byLicence {
		packages += len(list)

		if contains(policy.Allowed, licence) {
			continue
		}

		for _, pkg := range list {
			if slices.Contains(policy.Pinned, Offence{Licence: licence, Package: pkg.Name}) || contains(policy.Exempt, pkg.Name) {
				exempted = append(exempted, Offence{Licence: licence, Package: pkg.Name})
			} else {
				offences = append(offences, Offence{Licence: licence, Package: pkg.Name})
			}
		}
	}

	if packages == 0 {
		return 0, nil, nil, errNoPackages
	}

	sortOffences(offences)
	sortOffences(exempted)

	return packages, offences, exempted, nil
}

func sortOffences(list []Offence) {
	sort.Slice(list, func(i, j int) bool {
		if list[i].Licence != list[j].Licence {
			return list[i].Licence < list[j].Licence
		}

		return list[i].Package < list[j].Package
	})
}

func contains(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}

	return false
}

// Main runs the check and returns its exit code. With -print it prints the
// allow-list of the scope, comma-separated, for go-licenses.
func Main(_ context.Context, args []string, stdout, stderr io.Writer) int {
	out, errOut := kit.NewPrinter(stdout), kit.NewPrinter(stderr)

	flags := flag.NewFlagSet("licences", flag.ContinueOnError)
	flags.SetOutput(stderr)

	scope := flags.String("scope", ScopeShipped, "allow-list scope: shipped or tools")
	report := flags.String("report", "", "file holding the output of 'pnpm licenses list --json'")
	printList := flags.Bool("print", false, "print the allow-list of the scope and exit")

	if err := flags.Parse(args); err != nil {
		return kit.ExitCannotRun
	}

	policy, err := Load(*scope)
	if err != nil || len(policy.Allowed) == 0 {
		errOut.Printf("licences: no allow-list for scope %q: the check did not run\n", *scope)

		return kit.ExitCannotRun
	}

	if *printList {
		out.Printf("%s\n", strings.Join(policy.Allowed, ","))

		return exitFor(out, errOut, 0)
	}

	content, err := os.ReadFile(*report)
	if err != nil {
		errOut.Printf("licences: read the report: %v\n", err)

		return kit.ExitCannotRun
	}

	packages, offences, exempted, err := Evaluate(content, policy)
	if err != nil {
		errOut.Printf("licences: %v\n", err)

		return kit.ExitCannotRun
	}

	for _, exempt := range exempted {
		out.Printf("%s: exempt by name (allowlist.txt); its licence is reported as %q\n", exempt.Package, exempt.Licence)
	}

	for _, offence := range offences {
		out.Printf("%s: licence %q is not on the allow-list for scope %q\n", offence.Package, offence.Licence, *scope)
	}

	out.Printf("licences: scope %s, %d packages, %d exempt by name, %d not allowed\n", *scope, packages, len(exempted), len(offences))

	return exitFor(out, errOut, len(offences))
}

func exitFor(out, errOut *kit.Printer, offences int) int {
	switch {
	case out.Err() != nil || errOut.Err() != nil:
		return kit.ExitInternal
	case offences > 0:
		return kit.ExitViolation
	default:
		return kit.ExitClean
	}
}
