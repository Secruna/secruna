// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"io"
	"os"
)

// Exit codes. They follow scan-engine §5.8.
const (
	exitOK       = 0
	exitFail     = 1 // a gate failed or a measurement could not be completed
	exitUsage    = 2
	exitInternal = 3
)

const binaryName = "benchhook"

// version, commit and date are set at build time with -ldflags -X
// (tech-stack §4).
var (
	version = "0.0.0-dev"
	commit  = "unknown" //nolint:gochecknoglobals // set by the linker with -ldflags -X
	date    = "unknown" //nolint:gochecknoglobals // set by the linker with -ldflags -X
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run dispatches the sub-commands of guard-runtime §20.1-§20.2. Anything it does not know
// is a usage error, so that an unimplemented command can never exit with success.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "version" || args[0] == "--version") {
		if _, err := fmt.Fprintf(stdout, "%s %s (commit %s, built %s)\n", binaryName, version, commit, date); err != nil {
			return exitInternal
		}

		return exitOK
	}

	if len(args) > 0 {
		switch args[0] {
		case "gen-policy":
			return genPolicyCmd(args[1:], stdout, stderr)
		case "latency":
			return latencyCmd(context.Background(), args[1:], stdout, stderr)
		case "compare":
			return compareCmd(args[1:], stdout, stderr)
		case "concurrency":
			return concurrencyCmd(context.Background(), args[1:], stdout, stderr)
		case "kill":
			return killCmd(context.Background(), args[1:], stdout, stderr)
		case "import":
			return importCmd(args[1:], stdout, stderr)
		case "replay":
			return replayCmd(context.Background(), args[1:], stdout, stderr)
		}
	}

	if _, err := fmt.Fprintf(stderr, "usage: %s gen-policy | latency | compare | concurrency | kill | import | replay | version\n", binaryName); err != nil {
		return exitInternal
	}

	return exitUsage
}

// fail prints one line to stderr and returns code.
func fail(stderr io.Writer, code int, format string, a ...any) int {
	if _, err := fmt.Fprintf(stderr, binaryName+": "+format+"\n", a...); err != nil {
		return exitInternal
	}

	return code
}
