// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"
)

// Exit codes of scan-engine §5.8. ExitVerifyFailed is the code 1 of audit verify and evidence verify: verification
// failed or the signer is not verified.
const (
	ExitOK           = 0
	ExitFindings     = 1
	ExitVerifyFailed = 1
	ExitUsage        = 2
	ExitInternal     = 3
)

// errUsage marks a usage error (exit 2). Its texts are fixed: they name the
// problem, never the argument.
var errUsage = errors.New("unknown command, unknown flag, missing flag value or invalid flag value")

// Run runs one command line (without the program name) and returns its exit
// code. Every command writes its result to stdout in one write at its end,
// so that an internal error, including a recovered panic, leaves no partial
// output (scan-engine §5.8). The cobra command tree is built here, so
// that the guard hook fast path in cmd/secruna never builds it.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer, b Build) (code int) {
	defer func() {
		if recover() != nil {
			_, _ = fmt.Fprintln(stderr, "secruna: internal error")
			code = ExitInternal
		}
	}()

	code = ExitOK
	root := newRoot(ctx, stdout, stderr, b, &code)
	// A nil slice would make cobra read os.Args.
	root.SetArgs(append([]string{}, args...))

	cmd, err := root.ExecuteContextC(ctx)
	if err != nil {
		if cmd == nil {
			cmd = root
		}

		if !errors.Is(err, errUsage) {
			err = errUsage // cobra's own texts echo the argument
		}

		_, _ = fmt.Fprintf(stderr, "%s: %v\n\n%s", cmd.CommandPath(), err, cmd.UsageString())

		return ExitUsage
	}

	return code
}

func newRoot(ctx context.Context, stdout, stderr io.Writer, b Build, code *int) *cobra.Command {
	root := &cobra.Command{
		Use:           "secruna",
		Short:         "Scan agent and MCP configuration and report risky settings",
		SilenceErrors: true,
		SilenceUsage:  true,
		// The root has no behaviour of its own: without a command it is a
		// usage error.
		RunE: func(c *cobra.Command, args []string) error {
			show, _ := c.Flags().GetBool("version")
			if !show || len(args) != 0 {
				return errUsage
			}
			*code = writeVersion(stdout, stderr, b)
			return nil
		},
	}
	root.CompletionOptions.DisableDefaultCmd = true
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.SetFlagErrorFunc(func(*cobra.Command, error) error { return errUsage })

	// Help of the root is a usage error too (nothing on stdout, exit 2);
	// help of a command goes to stdout and exits 0.
	help := root.HelpFunc()
	root.SetHelpFunc(func(c *cobra.Command, args []string) {
		if c != root {
			help(c, args)
			return
		}

		_, _ = io.WriteString(stderr, c.UsageString())
		*code = ExitUsage
	})

	root.AddCommand(newLogin(ctx, stdout, stderr, b, code))
	root.AddCommand(newLogout(ctx, stdout, stderr, b, code))
	root.AddCommand(newSync(ctx, stdout, stderr, b, code))
	root.AddCommand(newScan(ctx, stdout, stderr, b, code))
	root.AddCommand(newRules(ctx, stdout, stderr, code))
	root.AddCommand(newReport(ctx, stdout, stderr, b, code))
	root.AddCommand(newFeed(ctx, stdout, stderr, code))
	root.AddCommand(newMCP(ctx, stdout, stderr, b, code))
	root.AddCommand(newGuard(ctx, stdout, stderr, b, code))
	root.AddCommand(newConfig(ctx, stdout, stderr, code))
	root.AddCommand(newStatus(ctx, stdout, stderr, code))
	root.AddCommand(newAudit(stdout, stderr, code))
	root.AddCommand(newEvidence(ctx, stdout, stderr, code))
	root.AddCommand(newVersion(stdout, stderr, b, code))
	root.Flags().Bool("version", false, "Print version, commit, build date and rules version")

	return root
}
