// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/mcpserver"
)

type mcpWriter struct{ io.Writer }

func (mcpWriter) Close() error { return nil }

func newMCP(ctx context.Context, stdout, stderr io.Writer, b Build, code *int) *cobra.Command {
	var roots []string
	cmd := &cobra.Command{Use: "mcp", Short: "MCP commands"}
	serve := &cobra.Command{
		Use: "serve", Short: "Serve MCP over stdio", Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			scan := func(ctx context.Context, path, severity string, rules []string) ([]byte, error) {
				sf := scanFlags{paths: []string{path}, scope: "repo", minSeverity: severity, rules: rules, failOn: "high", deterministic: true, ignoreRepoConf: true, quiet: true, outputArgs: []string{"json"}}
				if err := checkScanFlags(&sf); err != nil {
					return nil, err
				}
				var buf bytes.Buffer
				if status := runScan(ctx, &sf, &buf, io.Discard, b); status > ExitFindings {
					return nil, errors.New("scan_failed")
				}
				return buf.Bytes(), nil
			}
			if err := mcpserver.Serve(ctx, roots, b.Version, os.Stdin, mcpWriter{stdout}, scan); err != nil {
				_, _ = fmt.Fprintln(stderr, "secruna mcp: server_failed")
				*code = ExitInternal
			}
			return nil
		},
	}
	serve.Flags().StringArrayVar(&roots, "root", nil, "Repeatable root directory (default: current directory)")
	cmd.AddCommand(serve)
	return cmd
}
