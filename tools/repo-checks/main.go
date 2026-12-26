// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/secruna/secruna/tools/repo-checks/boundary"
	"github.com/secruna/secruna/tools/repo-checks/changeguard"
	"github.com/secruna/secruna/tools/repo-checks/changelog"
	"github.com/secruna/secruna/tools/repo-checks/claims"
	"github.com/secruna/secruna/tools/repo-checks/commitmsg"
	"github.com/secruna/secruna/tools/repo-checks/deps"
	"github.com/secruna/secruna/tools/repo-checks/egress"
	"github.com/secruna/secruna/tools/repo-checks/frameworks"
	"github.com/secruna/secruna/tools/repo-checks/fuzzlist"
	"github.com/secruna/secruna/tools/repo-checks/headers"
	"github.com/secruna/secruna/tools/repo-checks/kit"
	"github.com/secruna/secruna/tools/repo-checks/langfreeze"
	"github.com/secruna/secruna/tools/repo-checks/layout"
	"github.com/secruna/secruna/tools/repo-checks/licences"
	"github.com/secruna/secruna/tools/repo-checks/names"
	"github.com/secruna/secruna/tools/repo-checks/negctl"
	"github.com/secruna/secruna/tools/repo-checks/npmscripts"
	"github.com/secruna/secruna/tools/repo-checks/ownerids"
	"github.com/secruna/secruna/tools/repo-checks/platformgate"
	"github.com/secruna/secruna/tools/repo-checks/requiredtests"
	"github.com/secruna/secruna/tools/repo-checks/structure"
	"github.com/secruna/secruna/tools/repo-checks/tagverify"
	"github.com/secruna/secruna/tools/repo-checks/vulns"
	"github.com/secruna/secruna/tools/repo-checks/workflows"
)

type check func(ctx context.Context, args []string, stdout, stderr io.Writer) int

func checks() map[string]check {
	return map[string]check{
		"names": func(ctx context.Context, args []string, stdout, stderr io.Writer) int {
			return names.Main(ctx, args, stdout, stderr, names.Env{LookupEnv: os.LookupEnv, HomeDir: os.UserHomeDir})
		},
		"deps": func(ctx context.Context, args []string, stdout, stderr io.Writer) int {
			return deps.Main(ctx, args, stdout, stderr, deps.Env{Now: time.Now, Lookup: deps.GoList, Registry: deps.NpmRegistry})
		},
		"ownerids": func(ctx context.Context, args []string, stdout, stderr io.Writer) int {
			return ownerids.Main(ctx, args, stdout, stderr, names.Env{LookupEnv: os.LookupEnv, HomeDir: os.UserHomeDir})
		},
		"egress":  egress.Main,
		"headers": headers.Main,
		"layout":  layout.Main,
		// The runner placement of ADR 0026 item 6 and the rule
		// that a pull_request_target workflow executes nothing of the change
		// are part of the check "workflows"; the worst exit code counts.
		"workflows": func(ctx context.Context, args []string, stdout, stderr io.Writer) int {
			return max(workflows.Main(ctx, args, stdout, stderr), platformgate.RunnersMain(ctx, args, stdout, stderr),
				changeguard.WorkflowsMain(ctx, args, stdout, stderr))
		},
		"change-guard": changeguard.Main,
		"cooling-off": func(ctx context.Context, args []string, stdout, stderr io.Writer) int {
			return changeguard.CoolingOffMain(ctx, args, stdout, stderr, time.Now)
		},
		"platform-gate":     platformgate.Main,
		"licences":          licences.Main,
		"commit-messages":   commitmsg.Main,
		"negative-controls": negctl.Main,
		"npmscripts":        npmscripts.Main,
		"required-tests":    requiredtests.Main,
		"vulns":             vulns.Main,
		"structure":         structure.Main,
		"tag-verify":        tagverify.Main,
		"claims":            claims.Main,
		"fuzzlist":          fuzzlist.Main,
		"frameworks":        frameworks.Main,
		"boundary":          boundary.Main,
		"changelog":         changelog.Main,
		"langfreeze":        langfreeze.Main,
	}
}

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

// run dispatches to one check. An unknown or missing check name is exit code
// 2: a gate that is asked for and does not exist has not passed.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	table := checks()

	if len(args) > 0 {
		if selected, ok := table[args[0]]; ok {
			return selected(ctx, args[1:], stdout, stderr)
		}
	}

	known := make([]string, 0, len(table))
	for name := range table {
		known = append(known, name)
	}

	sort.Strings(known)

	if _, err := fmt.Fprintf(stderr, "repo-checks: unknown or missing check; known checks: %s\n", strings.Join(known, ", ")); err != nil {
		return kit.ExitInternal
	}

	return kit.ExitCannotRun
}
