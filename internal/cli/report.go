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
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/pkg/schema"
)

// maxReportInput is the largest saved result that report reads.
const maxReportInput = 64 << 20

// maxMergeTotal is the largest total size of the results that one merge
// reads: they are all held in memory.
const maxMergeTotal = 1 << 30

// errReportInput marks an input that cannot be read (exit 2). Its text
// never names the path.
var errReportInput = errors.New("a result cannot be read or is larger than 64 MiB")

// Refusals of the inputs of one merge (exit 2).
var (
	errMergeCount = errors.New("merge takes at most 10000 result files")
	errMergeTotal = errors.New("the results are together larger than 1 GiB")
)

// errPolicyInput marks a --policy file that cannot be read (exit 2).
var errPolicyInput = errors.New("the policy file cannot be read or is larger than 1 MiB")

// readResultFile reads one saved result, at most maxReportInput bytes.
func readResultFile(path string) ([]byte, error) {
	return readLimited(path, maxReportInput, errReportInput)
}

// readLimited is readBounded with errIn, whose text names no path, for any failure.
func readLimited(path string, limit int64, errIn error) ([]byte, error) {
	data, err := readBounded(path, limit)
	if err != nil {
		return nil, errIn
	}

	return data, nil
}

// readMergeInputs reads the results of one merge: at most
// report.MaxMergeInputs files of at most total bytes together. It stops at
// the first file past the total, so at most one more file is in memory.
func readMergeInputs(paths []string, total int) ([][]byte, error) {
	if len(paths) > report.MaxMergeInputs {
		return nil, errMergeCount
	}

	inputs := make([][]byte, 0, len(paths))

	for _, p := range paths {
		data, err := readResultFile(p)
		if err != nil {
			return nil, err
		}

		if total -= len(data); total < 0 {
			return nil, errMergeTotal
		}

		inputs = append(inputs, data)
	}

	return inputs, nil
}

// pdfFlags are the cover and policy flags of --format pdf.
type pdfFlags struct {
	title, client, assessor, policy string
}

func pdfOnlyFlags() []string { return []string{"title", "client-name", "assessor", "policy"} }

// newReport builds secruna report --format md|pdf SCAN.json and secruna report
// merge (scan-engine §6.5, §6.6).
func newReport(ctx context.Context, stdout, stderr io.Writer, b Build, code *int) *cobra.Command {
	var (
		format, out string
		pf          pdfFlags
	)

	cmd := &cobra.Command{
		Use:   "report --format md|pdf|html SCAN.json [-o FILE]",
		Short: "Render a saved scan result, or merge several into one report",
		Long: "Render a saved secruna.scan/v1 result as Markdown, as the PDF assessment report, or as one " +
			"self-contained HTML page that loads nothing from the network and prints to A4. PDF output " +
			"needs Typst 0.14 or 0.15 on PATH and writes report.pdf unless -o names another file. HTML " +
			"output exits with the exit code recorded in the result.",
		RunE: func(cmd *cobra.Command, args []string) error {
			if format != "md" && format != "pdf" && format != "html" {
				return usage("--format takes md, pdf or html")
			}

			if len(args) != 1 {
				return usage("report takes one result file")
			}

			if format != "pdf" && slices.ContainsFunc(pdfOnlyFlags(), cmd.Flags().Changed) {
				return usage("--title, --client-name, --assessor and --policy take effect only with --format pdf")
			}

			if format == "html" {
				*code = renderHTMLReport(ctx, args[0], out, stdout, stderr)

				return nil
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
	fl.StringVar(&format, "format", "", "output format: md, pdf or html")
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

	opts := report.PDFOptions{Title: pf.title, ClientName: pf.client, Assessor: pf.assessor, Generator: b.Version}
	if pf.policy != "" {
		if opts.Policy, err = readLimited(pf.policy, 1<<20, errPolicyInput); err != nil {
			return fail(err, ExitUsage)
		}
	}

	input, err := report.PreparePDF(res, opts)
	if err == nil {
		// The CLI starts Typst; the report package only fills its working directory.
		err = TypstRunner{}.Render(ctx, out, func(dir string) (int64, error) { return input.Epoch, input.WriteDir(ctx, dir) })
	}

	switch {
	case err == nil:
		return ExitOK
	case errors.Is(err, ErrTypstUnavailable), errors.Is(err, report.ErrInvalid):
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
			"mode or --fail-on are refused (exit 2). So are more than 10000 files, a file larger than 64 MiB and " +
			"files that are together larger than 1 GiB. A --compare result and a lock check are not merged; run.flags " +
			"names them as merged_dropped_members.",
		RunE: func(_ *cobra.Command, args []string) error {
			if len(args) == 0 {
				return usage("merge takes at least one result file")
			}

			inputs, err := readMergeInputs(args, maxMergeTotal)
			if err != nil {
				return usage(err.Error())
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

// renderHTMLReport renders the HTML report of a saved result and returns the exit code recorded in
// the result; 2 for an input that is refused (unreadable, invalid, an upload projection), 3 when
// the report cannot be rendered or written.
func renderHTMLReport(ctx context.Context, in, path string, stdout, stderr io.Writer) int {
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

	var run struct {
		ExitCode int `json:"exit_code"`
	}
	if json.Unmarshal(res.Run, &run) != nil {
		return fail(errors.New("the result does not decode"), ExitUsage)
	}

	data, err := report.RenderHTML(res)
	if errors.Is(err, report.ErrInvalid) {
		return fail(err, ExitUsage)
	}
	if err == nil {
		err = writeOutput(ctx, report.Output{Format: "html", Data: data, Findings: res.Findings}, path, stdout, stderr)
	}

	if err != nil {
		return fail(err, ExitInternal)
	}

	return run.ExitCode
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

const typstInstall = "Install Typst 0.14 or 0.15 from https://github.com/typst/typst/releases " +
	"(or with a package manager, for example brew install typst) and put typst on PATH. " +
	"Only secruna report --format pdf needs Typst; Markdown, JSON and SARIF do not"

// Errors of the Typst subprocess. Their texts are fixed; none carries output of Typst.
var (
	// ErrTypstUnavailable is wrapped by every refusal of the program on PATH.
	ErrTypstUnavailable = errors.New("typst is not available")
	// The refusals are composite literals, not fmt.Errorf calls: a package-level initialiser does no
	// work on the binary graph (guard-runtime rule 3, TestInitOrder).
	// ErrTypstNotFound means no executable Typst was found on PATH.
	ErrTypstNotFound error = &typstRefusal{"typst was not found on PATH."}
	// ErrTypstVersion means the version probe failed or returned an unsupported version.
	ErrTypstVersion error = &typstRefusal{"the typst on PATH is not a supported version."}
	// ErrTypstNoFonts means the embedded font probe failed or listed no fonts.
	ErrTypstNoFonts error = &typstRefusal{"typst lists no embedded font with --ignore-system-fonts, " +
		"so it cannot render the report without system fonts."}
	// ErrPDFOutput means the PDF could not be put at the output path.
	ErrPDFOutput = errors.New("write the report: the PDF output file cannot be written")
	// ErrTypstRun means a Typst invocation or its working directory setup failed.
	ErrTypstRun = errors.New("typst did not finish successfully")
)

// typstRefusal is a fixed refusal text that wraps ErrTypstUnavailable and ends with the installation instructions.
type typstRefusal struct{ reason string }

func (e *typstRefusal) Error() string {
	return "Typst is not available: " + e.reason + " " + typstInstall
}
func (e *typstRefusal) Unwrap() error { return ErrTypstUnavailable }

const (
	typstMaxOutput      = 64 << 10 // bytes of standard output kept from one run
	typstDefaultTimeout = 60 * time.Second
)

// TypstExec runs bin with args in dir and exactly env, without a shell, stdout to stdout, until ctx ends.
type TypstExec func(ctx context.Context, bin, dir string, env, args []string, stdout io.Writer) error

// TypstRunner runs the Typst CLI with PATH, HOME and SOURCE_DATE_EPOCH only.
type TypstRunner struct {
	Getenv  func(string) string // nil reads PATH and HOME of the process
	Timeout time.Duration       // limit of each run; 0 is 60 seconds
	Exec    TypstExec           // nil starts the program with os/exec; tests replace it
}

// Render locates a supported Typst, creates a private temporary directory (0700), lets write put the
// data file and the template into it and return the creation timestamp, compiles dir/main.typ,
// moves the PDF to out and removes the directory. Nothing is written when Typst is refused, and an
// earlier file at out stays as it is until the new PDF is complete.
func (r TypstRunner) Render(ctx context.Context, out string, write func(dir string) (int64, error)) error {
	out, err := filepath.Abs(out)
	if err != nil {
		return fmt.Errorf("%w: output path", ErrTypstRun)
	}
	bin, err := r.Locate(ctx)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "secruna-pdf-") // mode 0700
	if err != nil {
		return fmt.Errorf("%w: temporary directory", ErrTypstRun)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	epoch, err := write(dir)
	if err != nil {
		return err
	}

	return replacePDF(out, func(tmp string) error { return r.Compile(ctx, bin, dir, tmp, epoch) })
}

// replacePDF lets compile write a new file beside out and renames it to out when it is complete.
// On an error the new file is removed. The name ends in .pdf, because Typst takes the output format
// from the extension.
func replacePDF(out string, compile func(tmp string) error) (err error) {
	f, err := os.CreateTemp(filepath.Dir(out), ".secruna-report-*.pdf")
	if err != nil {
		return ErrPDFOutput // the error of the system names the path
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	if f.Close() != nil {
		return ErrPDFOutput
	}
	if err := compile(tmp); err != nil {
		return err
	}
	if err := finishPDF(tmp); err != nil {
		return err
	}
	if os.Rename(tmp, out) != nil {
		return ErrPDFOutput
	}

	return nil
}

// finishPDF refuses an empty file, which a Typst that wrote nothing leaves, and gives the new PDF
// the mode of the other report files on stable storage.
func finishPDF(tmp string) error {
	f, err := os.OpenFile(tmp, os.O_RDWR, 0) //nolint:gosec // G304: the file that replacePDF created
	if err != nil {
		return ErrPDFOutput
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return ErrPDFOutput
	}
	if fi.Size() == 0 {
		return fmt.Errorf("%w: it wrote no PDF", ErrTypstRun)
	}
	if f.Chmod(0o644) != nil || f.Sync() != nil {
		return ErrPDFOutput
	}

	return nil
}

// Locate finds typst in the first absolute PATH entry and requires a supported version and a bundled font.
func (r TypstRunner) Locate(ctx context.Context) (string, error) {
	bin := lookTypstPath(r.getenv("PATH"))
	if bin == "" {
		return "", ErrTypstNotFound
	}

	// From 0.14.0 (PDF/UA-1) to below 0.16.0; compiled here, not at initialisation (guard-runtime §2.1).
	versionLine := regexp.MustCompile(`^typst 0\.1[45]\.[0-9]+(?:[-+ ]|$)`)
	if out, err := r.run(ctx, bin, filepath.Dir(bin), "0", "--version"); err != nil || !versionLine.MatchString(strings.TrimSpace(out)) {
		return "", ErrTypstVersion
	}

	fonts, err := r.run(ctx, bin, filepath.Dir(bin), "0", "fonts", "--ignore-system-fonts")
	if err != nil || strings.TrimSpace(fonts) == "" {
		return "", ErrTypstNoFonts
	}

	return bin, nil
}

// Compile renders dir/main.typ with dir/data.json into out, an absolute path, with the command of
// scan-engine §6.5 step 4: bundled fonts only, no package path, the timestamp epoch, PDF/UA-1.
func (r TypstRunner) Compile(ctx context.Context, bin, dir, out string, epoch int64) error {
	t := strconv.FormatInt(epoch, 10)
	noPackages := filepath.Join(dir, "no-packages")

	_, err := r.run(ctx, bin, dir, t, "compile", "--root", dir, "--input", "data=data.json",
		"--ignore-system-fonts", "--package-path", noPackages, "--package-cache-path", noPackages,
		"--creation-timestamp", t, "--pdf-standard", "ua-1", filepath.Join(dir, "main.typ"), out)

	return err
}

func (r TypstRunner) run(ctx context.Context, bin, dir, epoch string, args ...string) (string, error) {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = typstDefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	run := r.Exec
	if run == nil {
		run = startTypst
	}
	env := []string{"PATH=" + r.getenv("PATH"), "HOME=" + r.getenv("HOME"), "SOURCE_DATE_EPOCH=" + epoch}
	out := &typstCapped{} // the program never blocks on a full pipe

	if err := run(ctx, bin, dir, env, args, out); err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("%w: stopped after %v", ErrTypstRun, timeout)
		}

		return "", ErrTypstRun // the error names the program path; Typst's own output may quote the input
	}

	return string(out.buf), nil
}

// startTypst is the Exec of the report command: the program found on PATH, no shell, standard error discarded.
func startTypst(ctx context.Context, bin, dir string, env, args []string, stdout io.Writer) error {
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // G204: bin is an absolute PATH entry; fixed arguments; no shell
	cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr, cmd.WaitDelay = env, dir, stdout, io.Discard, 500*time.Millisecond

	return cmd.Run()
}

func (r TypstRunner) getenv(name string) string {
	if r.Getenv != nil {
		return r.Getenv(name)
	}

	return os.Getenv(name) //nolint:forbidigo // called for PATH and HOME only, the variables the Typst child gets
}

// lookTypstPath returns the first absolute PATH entry that holds an executable typst, or "".
// Relative entries are skipped, so that the current directory never supplies the program.
func lookTypstPath(path string) string {
	name := "typst"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}

	for _, dir := range filepath.SplitList(path) {
		if !filepath.IsAbs(dir) {
			continue
		}

		cand := filepath.Join(dir, name)
		if fi, err := os.Stat(cand); err == nil && fi.Mode().IsRegular() &&
			(runtime.GOOS == "windows" || fi.Mode().Perm()&0o111 != 0) {
			return cand
		}
	}

	return ""
}

// typstCapped keeps the first typstMaxOutput bytes and discards the rest; the program never blocks on a pipe.
type typstCapped struct{ buf []byte }

func (c *typstCapped) Write(p []byte) (int, error) {
	if room := typstMaxOutput - len(c.buf); room > 0 {
		c.buf = append(c.buf, p[:min(room, len(p))]...)
	}

	return len(p), nil
}
