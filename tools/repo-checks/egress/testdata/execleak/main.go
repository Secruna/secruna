//go:build egressleak

// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"os"
	"slices"

	"github.com/secruna/secruna/internal/cli"
)

func main() {
	if slices.Contains(os.Args, "--pr-base-dir") {
		// Even an unsuccessful child execution must fail the gate.
		_, _ = os.StartProcess("/nonexistent-exec-control", []string{"exec-control"}, &os.ProcAttr{})
	}
	os.Exit(cli.Run(context.Background(), os.Args[1:], os.Stdout, os.Stderr, cli.Build{Version: "0.0.0-execleak", Commit: "unknown", Date: "unknown"}))
}
