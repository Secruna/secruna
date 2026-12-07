// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/guard/hook"
)

// Exit codes of the placeholder. They follow scan-engine §5.8.
const (
	exitOK       = 0
	exitUsage    = 2
	exitInternal = 3
)

const binaryName = "secruna"

// version, commit and date are set at build time with -ldflags -X
// (tech-stack §4).
var (
	version = "0.0.0-dev"
	commit  = "unknown" //nolint:gochecknoglobals // set by the linker with -ldflags -X
	date    = "unknown" //nolint:gochecknoglobals // set by the linker with -ldflags -X
)

// rootProbe is empty in every build except the probe build of the init-order
// test (tech-stack §11 row 3), which sets it with
// -ldflags -X. When set, the root command constructor reports each call.
var rootProbe string //nolint:gochecknoglobals // set by the linker with -ldflags -X in the probe build only

// main dispatches the hook before anything else (guard-runtime
// §2.1 rule 2): "guard hook" never reaches the root command.
func main() {
	if isHookFastPath(os.Args[1:]) {
		// cli.HookApprovals builds the approvals client only for an approver-routed Ask of an
		// enrolled device (rule R4); it builds no command tree.
		hook.MainWith(os.Args[3:], os.Getenv, version, cli.HookApprovals) // answers and exits; does not return
	}

	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// isHookFastPath reports whether the arguments after the program name begin
// with exactly "guard hook".
func isHookFastPath(args []string) bool {
	return len(args) >= 2 && args[0] == "guard" && args[1] == "hook"
}

// newRoot is the only route from package main into internal/cli, whose Run
// builds the cobra root command (TestOnlyNewRootReachesTheCommandTree). It
// carries the probe, so that the probe build reports every construction.
func newRoot(stderr io.Writer) func(context.Context, []string, io.Writer, io.Writer, cli.Build) int {
	if rootProbe != "" {
		_, _ = io.WriteString(stderr, rootProbe+"\n") // probe build only; the marker is the whole purpose
	}

	return cli.Run
}

// run dispatches the command line of the slow path. main hands "guard hook"
// to the hook (tech-stack §4, fast path) before it calls run; a caller
// that passes it here all the same gets a usage error and never reaches the
// command tree (fail closed). "version" prints the build identity; everything
// else goes to the cobra command tree of internal/cli, which is built only
// on that path.
func run(args []string, stdout, stderr io.Writer) int {
	if isHookFastPath(args) {
		if _, err := fmt.Fprintf(stderr, "%s: pre-alpha placeholder: guard hook is not implemented yet\n", binaryName); err != nil {
			return exitInternal
		}

		return exitUsage
	}

	return newRoot(stderr)(context.Background(), args, stdout, stderr, cli.Build{Version: version, Commit: commit, Date: date})
}
