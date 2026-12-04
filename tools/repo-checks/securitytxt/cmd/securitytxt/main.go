// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"io"
	"os"
	"time"

	"github.com/secruna/secruna/tools/repo-checks/securitytxt"
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

// env is the process environment of the check: the real clock.
func env() securitytxt.Env { return securitytxt.Env{Now: time.Now} }

// run is the command with the real clock.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return securitytxt.Main(ctx, args, stdout, stderr, env())
}
