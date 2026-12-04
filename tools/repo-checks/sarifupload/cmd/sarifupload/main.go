// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"io"
	"os"

	"github.com/secruna/secruna/tools/repo-checks/sarifupload"
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

// run is the command; the check itself is tested in package sarifupload.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return sarifupload.Main(ctx, args, stdout, stderr)
}
