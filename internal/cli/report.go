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
	"os/exec"
	"time"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/pkg/schema"
)

// maxReportInput is the largest saved result that report reads.
const maxReportInput = 64 << 20

// errReportInput marks an input that cannot be read (exit 2). Its text
// never names the path.
var errReportInput = errors.New("a result cannot be read or is larger than 64 MiB")

// errPolicyInput marks a --policy file that cannot be read (exit 2).
var errPolicyInput = errors.New("the policy file cannot be read or is larger than 1 MiB")

// readResultFile reads one saved result, at most maxReportInput bytes.
func readResultFile(path string) ([]byte, error) {
	return readLimited(path, maxReportInput, errReportInput)
}

// readLimited reads the file path, at most limit bytes; any failure is errIn.
func readLimited(path string, limit int, errIn error) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: reading the file the user names is the purpose of this command
	if err != nil {
		return nil, errIn
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || len(data) > limit {
		return nil, errIn
	}

	return data, nil
}

// pdfFlags are the cover and policy flags of --format pdf.
type pdfFlags struct {
	title, client, assessor, policy string
}

// newReport builds secruna report --format md|pdf SCAN.json and secruna report
// merge (scan-engine §6.5, §6.6).
func newReport(ctx context.Context, stdout, stderr io.Writer, b Build, code *int) *cobra.Command {
	var (
		format, out string
		pf          pdfFlags
	)

	cmd := &cobra.Command{
		Use:   "report --format md|pdf SCAN.json [-o FILE]",
		Short: "Render a saved scan result, or merge several into one report",
		Long: "Render a saved secruna.scan/v1 result as Markdown, or as the PDF assessment report. PDF output " +
			"needs Typst 0.14 or 0.15 on PATH and writes report.pdf unless -o names another file.",
		RunE: func(_ *cobra.Command, args []string) error {
			if format != "md" && format != "pdf" {
				return usage("--format takes md or pdf")
			}

			if len(args) != 1 {
				return usage("report takes one result file")
			}

			if format == "pdf" {
				if out == "" {
					out = "report.pdf"
				}

				*code = renderPDF(ctx, stderr, b, args[0], out, pf)

				return nil
			}

			*code = renderSaved(ctx, args[0], out, stdout, stderr)

			return nil
		},
	}

	fl := cmd.Flags()
	fl.StringVar(&format, "format", "", "output format: md or pdf")
	fl.StringVarP(&out, "output", "o", "", "write to FILE instead of standard output (pdf: report.pdf)")
	fl.StringVar(&pf.title, "title", "", "pdf: title on the cover")
	fl.StringVar(&pf.client, "client-name", "", "pdf: client name on the cover and in the page header")
	fl.StringVar(&pf.assessor, "assessor", "", "pdf: assessor on the cover")
	fl.StringVar(&pf.policy, "policy", "", "pdf: policy file shown instead of the generated starter policy")
	cmd.AddCommand(newReportMerge(ctx, stdout, stderr, code))

	return cmd
}

// renderPDF renders the PDF assessment report and returns the exit code: 0 when it was
// written, 2 for an input or a Typst that is refused, 3 when the render failed.
func renderPDF(ctx context.Context, stderr io.Writer, b Build, in, out string, pf pdfFlags) int {
	fail := func(err error, exit int) int {
		_, _ = fmt.Fprintf(stderr, "secruna report: %v\n", err)
		return exit
	}

	raw, err := readResultFile(in)
	if err != nil {
		return fail(err, ExitUsage)
	}

	res, err := report.ReadResult(raw)
	if err != nil {
		return fail(err, ExitUsage)
	}

	opts := report.PDFOptions{Title: pf.title, ClientName: pf.client, Assessor: pf.assessor, Generator: b.Version, Exec: execTypst}
	if pf.policy != "" {
		if opts.Policy, err = readLimited(pf.policy, 1<<20, errPolicyInput); err != nil {
			return fail(err, ExitUsage)
		}
	}

	err = report.RenderPDF(ctx, res, out, opts)

	switch {
	case err == nil:
		return ExitOK
	case errors.Is(err, report.ErrTypstUnavailable), errors.Is(err, report.ErrInvalid):
		return fail(err, ExitUsage)
	default:
		return fail(err, ExitInternal)
	}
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

// execTypst is the typst.Exec of report --format pdf: nothing below internal/scan starts a process.
func execTypst(ctx context.Context, bin, dir string, env, args []string, stdout io.Writer) error {
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // G204: bin is an absolute PATH entry; fixed arguments; no shell
	cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr, cmd.WaitDelay = env, dir, stdout, io.Discard, 500*time.Millisecond

	return cmd.Run()
}
