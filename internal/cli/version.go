// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"io"

	"github.com/spf13/cobra"
)

// Build is the identity of the binary, set by the linker in cmd/secruna.
type Build struct {
	// Version is the semantic version, with or without a leading v.
	Version string
	// Commit is the source revision, or unknown for a development build.
	Commit string
	// Date is the build date, or unknown for a development build.
	Date string
}

func writeVersion(stdout, stderr io.Writer, b Build) int {
	if b.Commit == "" {
		b.Commit = "unknown"
	}
	if b.Date == "" {
		b.Date = "unknown"
	}
	if _, err := fmt.Fprintf(stdout, "secruna %s (commit %s, built %s, rules %s)\n", b.Version, b.Commit, b.Date, rulesVersion); err != nil {
		_, _ = fmt.Fprintln(stderr, "secruna version: output failed")
		return ExitInternal
	}
	return ExitOK
}

func newVersion(stdout, stderr io.Writer, b Build, code *int) *cobra.Command {
	return &cobra.Command{
		Use: "version", Short: "Print version, commit, build date and rules version",
		Args: cobra.NoArgs,
		Run:  func(*cobra.Command, []string) { *code = writeVersion(stdout, stderr, b) },
	}
}
