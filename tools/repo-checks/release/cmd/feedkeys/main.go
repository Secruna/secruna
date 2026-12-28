// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"io"
	"os"

	"github.com/secruna/secruna/pkg/sign/keysets"
	"github.com/secruna/secruna/tools/repo-checks/release"
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

// run checks the feed key set that this build embeds, under the feed-root key set that it embeds.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return release.Main(ctx, args, stdout, stderr, keysets.FeedRoot(), keysets.FeedKeySet())
}
