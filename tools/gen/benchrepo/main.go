// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"time"
)

// defaultOut is the output directory when --out is not given: under .cache/,
// which the repository's .gitignore excludes, so a run from the repository
// root cannot leave agent configuration files where they could be committed.
const defaultOut = ".cache/bench-10k"

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	f := flag.NewFlagSet("benchrepo", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	seed := f.Int64("seed", 1, "deterministic seed")
	out := f.String("out", defaultOut, "new output directory")
	if err := f.Parse(args); err != nil || f.NArg() != 0 || *out == "" || len(*out) > 4096 {
		_, _ = fmt.Fprintln(stderr, "usage: benchrepo --seed INTEGER --out NEW_DIRECTORY")
		return 2
	}
	if err := generate(ctx, *out, *seed); err != nil {
		_, _ = fmt.Fprintln(stderr, "benchrepo: generation failed; destination must be new and writable")
		return 1
	}
	return reportDone(stdout, stderr)
}

// reportDone reports success; a caller that cannot read it gets exit code 1.
func reportDone(stdout, stderr io.Writer) int {
	if _, err := fmt.Fprintln(stdout, "bench-10k generated"); err != nil {
		_, _ = fmt.Fprintln(stderr, "benchrepo: generated, but standard output failed")
		return 1
	}
	return 0
}
