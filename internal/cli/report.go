// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/pkg/schema"
)

// maxReportInput is the largest saved result that report reads.
const maxReportInput = 64 << 20

// errReportInput marks an input that cannot be read (exit 2). Its text
// never names the path.
var errReportInput = errors.New("a result cannot be read or is larger than 64 MiB")

// readResultFile reads one saved result, at most maxReportInput bytes.
func readResultFile(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: reading the result file the user names is the purpose of this command
	if err != nil {
		return nil, errReportInput
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxReportInput+1))
	if err != nil || len(data) > maxReportInput {
		return nil, errReportInput
	}

	return data, nil
}

// newReport builds secruna report --format md SCAN.json and secruna report
// merge (scan-engine §6.6). PDF output is not in this build.
func newReport(ctx context.Context, stdout, stderr io.Writer, code *int) *cobra.Command {
	var format, out string

	cmd := &cobra.Command{
		Use:   "report --format md SCAN.json [-o FILE]",
		Short: "Render a saved scan result, or merge several into one report",
		RunE: func(_ *cobra.Command, args []string) error {
			if format != "md" {
				return usage("--format takes md")
			}

			if len(args) != 1 {
				return usage("report takes one result file")
			}

			*code = renderSaved(ctx, args[0], out, stdout, stderr)

			return nil
		},
	}
	cmd.Flags().StringVar(&format, "format", "", "output format: md")
	cmd.Flags().StringVarP(&out, "output", "o", "", "write to FILE instead of standard output")
	cmd.AddCommand(newReportMerge(ctx, stdout, stderr, code))

	return cmd
}

func newReportMerge(ctx context.Context, stdout, stderr io.Writer, code *int) *cobra.Command {
	var out string

	cmd := &cobra.Command{
		Use:   "merge A.json B.json ... [-o merged.json]",
		Short: "Merge scan results, such as --scope user results of many devices, into one organisation report",
		Long: "Merge scan results into one secruna.scan/v1 result with an assessment roll-up. A unit \"user\" is " +
			"renamed user:<run.host>, or user:<n> by argument position when the result has no host; collect with " +
			"--unit-label to choose the name. Unit ids must be unique, and results of another major schema version, " +
			"mode or --fail-on are refused (exit 2).",
		RunE: func(_ *cobra.Command, args []string) error {
			if len(args) == 0 {
				return usage("merge takes at least one result file")
			}

			inputs := make([][]byte, 0, len(args))
			for _, a := range args {
				data, err := readResultFile(a)
				if err != nil {
					return usage(err.Error())
				}

				inputs = append(inputs, data)
			}

			res, err := report.Merge(inputs)
			if errors.Is(err, report.ErrMergeRefused) {
				_, _ = fmt.Fprintf(stderr, "secruna report merge: %v\n", err)
				*code = ExitUsage

				return nil
			}

			*code = writeResult(ctx, res, err, out, stdout, stderr)

			return nil
		},
	}
	cmd.Flags().StringVarP(&out, "output", "o", "", "write to FILE instead of standard output")

	return cmd
}

// writeResult renders res as JSON and writes it; an error is exit 3.
func writeResult(ctx context.Context, res schema.Result, err error, path string, stdout, stderr io.Writer) int {
	var data []byte
	if err == nil {
		data, err = report.RenderJSON(res)
	}

	if err == nil {
		err = writeOutput(ctx, report.Output{Format: "json", Data: data, Findings: res.Findings}, path, stdout, stderr)
	}

	if err != nil {
		_, _ = fmt.Fprintf(stderr, "secruna report: %v\n", err)
		return ExitInternal
	}

	return ExitOK
}

// renderSaved renders the Markdown report of a saved result.
func renderSaved(ctx context.Context, in, path string, stdout, stderr io.Writer) int {
	data, err := readResultFile(in)
	if err == nil && schema.Validate(schema.ScanV1, data) != nil {
		err = errors.New("the result does not validate against secruna.scan/v1")
	}

	var res schema.Result
	if err == nil && json.Unmarshal(data, &res) != nil {
		err = errors.New("the result does not decode")
	}

	if err != nil {
		_, _ = fmt.Fprintf(stderr, "secruna report: %v\n", err)
		return ExitUsage
	}

	md, err := report.RenderMarkdownWithAssessment(res, report.MarkdownOptions{})
	if err == nil {
		err = writeOutput(ctx, report.Output{Format: "md", Data: md, Findings: res.Findings}, path, stdout, stderr)
	}

	if err != nil {
		_, _ = fmt.Fprintf(stderr, "secruna report: %v\n", err)
		return ExitInternal
	}

	return ExitOK
}

// writeOutput writes out through report.SafeWriter to path, or to stdout
// when path is empty; late-redaction diagnostics go to stderr.
func writeOutput(ctx context.Context, out report.Output, path string, stdout, stderr io.Writer) error {
	w := report.SafeWriter{Stdout: stdout, Stderr: stderr}

	var diags []schema.Diagnostic

	var err error
	if path == "" {
		diags, err = w.ToStdout(ctx, out)
	} else {
		diags, err = w.ToFile(ctx, path, out)
	}

	for _, d := range diags {
		_, _ = fmt.Fprintf(stderr, "secruna report: %s: %s\n", d.Code, d.Message)
	}

	if err != nil {
		return fmt.Errorf("cli: write the report: %w", err)
	}

	return nil
}
