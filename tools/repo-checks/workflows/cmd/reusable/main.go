// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/secruna/secruna/tools/repo-checks/kit"
	"github.com/secruna/secruna/tools/repo-checks/workflows"
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if !workflows.ReusableTree(args) {
		if _, err := fmt.Fprintln(stderr, "workflows: the check did not run: the tree is unreadable or holds a workflow that starts on something other than workflow_call"); err != nil {
			return kit.ExitInternal
		}

		return kit.ExitCannotRun
	}

	return workflows.Main(ctx, args, stdout, stderr)
}
