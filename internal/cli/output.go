// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/internal/scan/baseline"
	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/internal/scan/sarif"
	"github.com/secruna/secruna/pkg/schema"
)

// outputSpec is one --output FMT[=FILE]; file "" is stdout.
type outputSpec struct {
	format, file string
}

// parseOutputs parses every --output value. At most one output goes to
// stdout, and --format names the stdout format only when no --output does
// (ux §2.2, FR-1.9).
func parseOutputs(sf *scanFlags) error {
	sf.outputs = nil
	stdouts := 0

	for _, v := range sf.outputArgs {
		format, file, hasFile := strings.Cut(v, "=")
		if !slices.Contains([]string{"table", "md", "json", "sarif", "codequality", "junit", "html"}, format) || (hasFile && file == "") {
			return usage("--output takes table, md, json, sarif, codequality, junit or html, each optionally =FILE")
		}

		if !hasFile {
			stdouts++
		}

		sf.outputs = append(sf.outputs, outputSpec{format: format, file: file})
	}

	switch {
	case stdouts > 1:
		return usage("at most one --output may write to stdout; name a FILE for the others")
	case stdouts == 1 && sf.format != "":
		return usage("--format and an --output without FILE both name the stdout format")
	}

	return nil
}

// outputSpecs returns the outputs of the run and the table options of
// stdout. Without --output, stdout gets --format or the default of
// scan-engine §6.3 (table on a terminal, md otherwise); with file
// outputs only, stdout gets --format when it is given, else nothing.
// The environment (NO_COLOR, COLUMNS) is not passed: only cmd/secruna may
// read it, and until it hands it in the table is never coloured and is 100
// columns wide (fail safe: no escape sequences).
func outputSpecs(sf *scanFlags, stdout io.Writer) ([]outputSpec, report.TableOptions) {
	st, _ := stdout.(interface{ Stat() (fs.FileInfo, error) })
	def, opts := report.ForStdout(st, report.StdoutSettings{
		NoColorFlag: sf.noColor, Verbose: sf.verbose, MinSeverity: sf.minSeverity,
	})

	specs := slices.Clone(sf.outputs)

	switch {
	case len(specs) == 0:
		specs = append(specs, outputSpec{format: cmp.Or(sf.format, def)})
	case sf.format != "":
		specs = append(specs, outputSpec{format: sf.format})
	}

	return specs, opts
}

// pending is one rendered output; path "" is stdout.
type pending struct {
	path string
	out  report.Output
}

// writeOutputs assembles the result, renders every output, and only then
// writes: the files one by one, each atomically through report.SafeWriter,
// stdout last. On a failed write the files this run has already written
// (the split files of --sarif-split included) are removed and stdout gets
// nothing, so exit 3 leaves no partial result (scan-engine §5.8); a file
// that existed at one of those paths before the run is removed too, and a
// directory created for --sarif-split stays. Outputs go only to the paths
// the user named.
func writeOutputs(ctx context.Context, sf *scanFlags, sc *scanned, start engine.Start, exit, rulesCount int, stdout, stderr io.Writer, b Build) int {
	res, err := assemble(sf, sc, start, exit, rulesCount, b)
	if err != nil {
		return internalError(stderr, "the result is invalid")
	}

	// JUnit failures follow --fail-on, not --min-severity: its result is
	// assembled the same way from the findings before the display filter.
	junit := res
	if slices.ContainsFunc(sf.outputs, func(o outputSpec) bool { return o.format == "junit" }) {
		unfiltered := *sc
		unfiltered.res.Findings, unfiltered.hidden = sc.junitFindings, 0

		if junit, err = assemble(sf, &unfiltered, start, exit, rulesCount, b); err != nil {
			return internalError(stderr, "the result is invalid")
		}
	}

	plan, diags, code := render(sf, &res, &junit, sc, start, stdout, stderr)
	if code != ExitOK {
		return code
	}

	if sf.writeBaseline != "" {
		meta := baseline.Meta{ToolVersion: trimV(b.Version), RulesVersion: rulesVersion}
		if !sf.deterministic {
			meta.CreatedAt = start.At
		}

		data, err := baseline.Encode(sc.current, meta)
		if err != nil {
			return internalError(stderr, "the baseline is invalid")
		}

		plan = append(plan, pending{path: sf.writeBaseline, out: report.Output{Format: "baseline", Data: data}})
	}

	// Files first, stdout last: stdout cannot be taken back.
	slices.SortStableFunc(plan, func(a, c pending) int { return cmp.Compare(boolInt(a.path == ""), boolInt(c.path == "")) })

	w := report.SafeWriter{Stdout: stdout, Stderr: stderr}

	var written []string

	for _, p := range plan {
		late, err := writeOne(ctx, w, sf, p)
		if err != nil {
			for _, f := range written {
				_ = os.Remove(f)
			}

			return internalError(stderr, "an output cannot be written; no output was kept")
		}

		if p.path != "" {
			written = append(written, p.path)
		}

		diags = append(diags, late...)
	}

	for _, d := range diags {
		warn(sf, stderr, d.Code+": "+d.Message)
	}

	return exit
}

// writeOne writes one pending output; the --sarif-split directory is
// created first.
func writeOne(ctx context.Context, w report.SafeWriter, sf *scanFlags, p pending) ([]schema.Diagnostic, error) {
	if p.path == "" {
		return w.ToStdout(ctx, p.out)
	}

	if sf.sarif.split != "" && filepath.Dir(p.path) == filepath.Clean(sf.sarif.split) {
		if err := os.MkdirAll(sf.sarif.split, 0o750); err != nil {
			return nil, fmt.Errorf("cli: create the --sarif-split directory: %w", err)
		}
	}

	return w.ToFile(ctx, p.path, p.out)
}

func boolInt(b bool) int {
	if b {
		return 1
	}

	return 0
}

// executed is run.executed: each program run as "<absolute path>
// --version", or with --deterministic as "<program> --version", because the
// absolute path names the host's directories and user (scan-engine §5.7).
func executed(res engine.Result, deterministic bool) []string {
	if !deterministic {
		return res.Executed
	}

	out := make([]string, 0, len(res.ExecutedPrograms))
	for _, p := range res.ExecutedPrograms {
		out = append(out, p+" --version")
	}

	return out
}

// assemble builds the result secruna.scan/v1 of the run (scan-engine
// §5.2, §5.7) with the baselined count and the assessment roll-up.
func assemble(sf *scanFlags, sc *scanned, start engine.Start, exit, rulesCount int, b Build) (schema.Result, error) {
	mode := "local"
	if sf.staged {
		mode = "staged"
	}
	in := report.Input{
		Tool: report.Tool{
			Version: trimV(b.Version), RulesVersion: rulesVersion, RulesCount: rulesCount,
			Feed: reportFeed(sc.feed),
		},
		Run: report.Run{
			Scope: sf.scope, Mode: mode, Deterministic: sf.deterministic, Complete: sc.res.Complete,
			IncompleteReason: sc.res.IncompleteReason, FailOn: sf.failOn, ExitCode: exit, Flags: runFlags(sf),
			Executed: executed(sc.res, sf.deterministic),
		},
		Paths:       sc.host.pathMap(),
		ConfigRoots: sc.host.configRoots(),
		Findings:    sc.res.Findings,
		Diagnostics: sc.res.Diagnostics,
		NotAssessed: sc.res.NotAssessed,
		Hidden:      sc.hidden,
		Suppressed:  sc.suppressed,
	}

	// Coverage and JUnit use the same per-unit rule selections, including
	// rules that produced no findings. Coverage sorts and deduplicates them.
	for _, selected := range sc.junitRules {
		in.Rules = append(in.Rules, selected...)
	}

	// The unit and client header nodes have no file; the inventory reads
	// only nodes of a file, and an empty path has no logical form. Files of
	// no agent client (cross-tool scripts and .env files) are not clients.
	for _, n := range sc.res.Nodes {
		if id, ok := inventoryClient(n.Client); n.File != "" && ok {
			n.Client = id
			in.Nodes = append(in.Nodes, n)
		}
	}

	for _, f := range sc.res.ConfigFiles {
		if id, ok := inventoryClient(f.Client); ok {
			file := report.ConfigFile{Unit: f.Unit, Client: id, Scope: f.Scope, Path: f.Path, AlsoReadBy: f.AlsoReadBy}
			for _, v := range sc.res.Versions {
				if v.Client == f.Client {
					file.Version = v.Version
					break
				}
			}
			in.ConfigFiles = append(in.ConfigFiles, file)
		}
	}

	if slices.Contains([]string{"darwin", "linux", "windows"}, runtime.GOOS) {
		in.Run.OS = runtime.GOOS
	}

	in.Run.Roots = sc.host.args
	if host, err := os.Hostname(); err == nil {
		in.Run.Host = host
	}

	for _, u := range sc.res.Units {
		unit := report.Unit{ID: u.ID, Kind: "repository", FilesExamined: u.FilesExamined, Root: sc.host.unitRoot(u.ID)}
		if u.ID == engine.UserUnit || strings.HasPrefix(u.ID, engine.UserUnit+":") {
			unit.Kind, unit.Root = "user", sc.host.home
		}

		in.Units = append(in.Units, unit)
		in.Run.FilesExamined += u.FilesExamined
	}

	res, err := report.Assemble(in)
	if err != nil {
		return schema.Result{}, err
	}

	facts := report.RunFacts{Deterministic: sf.deterministic, StartedAt: start.At, FinishedAt: engine.SystemClock().UTC()}
	if start.Fixed {
		facts.Today = start.Today
	}

	if facts.FinishedAt.Before(facts.StartedAt) {
		facts.FinishedAt = facts.StartedAt
	}

	if res, err = report.Finish(res, facts); err != nil {
		return schema.Result{}, err
	}

	if sc.baseline != nil {
		if err := setBaselined(&res, *sc.baseline); err != nil {
			return schema.Result{}, err
		}
	}

	if sc.comparison != nil {
		if res.Comparison, err = sc.comparison.JSON(); err != nil {
			return schema.Result{}, err
		}
	}

	if sf.report == "assessment" {
		if res.Assessment, err = report.Assessment(res); err != nil {
			return schema.Result{}, err
		}
	}

	return res, nil
}

// scanHost are the absolute directories of the run, from which the result
// makes logical paths (scan-engine §5.3).
type scanHost struct {
	home  string
	args  []string          // the PATH arguments, absolute
	units []report.UnitRoot // the repository units; two roots when a PATH reaches one through a link
	user  []paths.Root      // the configuration roots; nil when the scope has no user unit
}

// addUnit records the unit at root that the PATH argument p names.
func (h *scanHost) addUnit(id, root, p string) {
	h.units = append(h.units, report.UnitRoot{ID: id, Root: root})

	abs, err := filepath.Abs(p)
	if err != nil || abs == root {
		return
	}

	if resolved, err := filepath.EvalSymlinks(abs); err == nil && resolved == root {
		h.units = append(h.units, report.UnitRoot{ID: id, Root: abs})
	}
}

// unitRoot is the root of the repository unit id; "" when it has none.
func (h scanHost) unitRoot(id string) string {
	for _, u := range h.units {
		if u.ID == id {
			return u.Root
		}
	}

	return ""
}

// pathMap holds the host roots of the run and the system locations that the
// discovery table reads on this operating system.
func (h scanHost) pathMap() report.PathMap {
	pm := report.PathMap{Home: h.home, Units: h.units}

	for _, r := range h.user {
		dir := r.Dir
		// These two variables name the parent of the client's directory.
		if r.Var == "XDG_CONFIG_HOME" || r.Var == "APPDATA" {
			dir = filepath.Dir(dir)
		}

		if r.Var != "" && dir != h.home {
			pm.Vars = append(pm.Vars, report.VarRoot{Var: r.Var, Root: dir})
		}
	}

	pm.System = systemPaths(runtime.GOOS)

	return pm
}

// configRoots is inventory.config_roots (scan-engine §2.4). The shell roots
// belong to no single client.
func (h scanHost) configRoots() []report.ConfigRoot {
	clients := map[paths.RootName]string{
		paths.RootClaude: "claude-code", paths.RootCodex: "codex", paths.RootCopilot: "copilot",
		paths.RootCursorCLI: "cursor", paths.RootVSCodeUser: "vscode",
	}

	var out []report.ConfigRoot
	for _, r := range h.user {
		out = append(out, report.ConfigRoot{Client: cmp.Or(clients[r.Name], "generic"), Root: r.Dir, Variable: r.Var, Active: r.Active})
	}

	return out
}

// systemPaths returns the directories of the managed files that discovery
// reads on goos, each with a trailing slash. Their paths are the same on
// every machine and are shown as they are.
func systemPaths(goos string) []string {
	var out []string

	for _, row := range discover.Table() {
		if p := row.Path.For(goos); row.Base == discover.BaseSystem && row.NotRead == "" && p != "" {
			out = append(out, path.Dir(p)+"/")
		}
	}

	slices.Sort(out)

	return slices.Compact(out)
}

// inventoryClient returns the result schema's client id ($defs/client of
// secruna.scan/v1) for a discovery client id, and whether it is a client at
// all: only those enter the inventory. Discovery names Gemini CLI "gemini";
// cross-tool files (scripts, .env) belong to no client.
func inventoryClient(id string) (string, bool) {
	switch id {
	case "gemini":
		return "gemini-cli", true
	case "claude-code", "claude-desktop", "codex", "copilot", "cursor", "gemini-cli", "generic", "github-actions", "vscode", "windsurf":
		return id, true
	}

	return "", false
}

// setBaselined writes the baselined member and summary.baselined.
func setBaselined(res *schema.Result, s baseline.Summary) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("cli: encode baselined: %w", err)
	}

	var summary map[string]json.RawMessage
	if err := json.Unmarshal(res.Summary, &summary); err != nil {
		return fmt.Errorf("cli: decode summary: %w", err)
	}

	summary["baselined"] = json.RawMessage(fmt.Sprint(s.Count))

	sum, err := json.Marshal(summary)
	if err != nil {
		return fmt.Errorf("cli: encode summary: %w", err)
	}

	res.Baselined, res.Summary = raw, sum

	return nil
}

// render renders every output of the run into memory. It returns the
// pending writes and the diagnostics of the SARIF renderer, or an exit
// code: 2 for more SARIF runs than fit in one file, 3 for any other error.
// junit is the result with the findings that --min-severity hides; only
// the junit format reads it.
func render(sf *scanFlags, res, junit *schema.Result, sc *scanned, start engine.Start, stdout, stderr io.Writer) ([]pending, []schema.Diagnostic, int) {
	specs, topts := outputSpecs(sf, stdout)

	var (
		plan  []pending
		diags []schema.Diagnostic
	)

	for _, o := range specs {
		var (
			data []byte
			err  error
		)

		findings := res.Findings

		switch o.format {
		case "codequality":
			data, err = report.RenderCodeQuality(*res)
		case "junit":
			findings = junit.Findings
			data, err = report.RenderJUnit(*junit, sc.junitRules)
		case "json":
			data, err = report.RenderJSON(*res)
		case "html":
			data, err = report.RenderHTML(*res)
		case "md":
			data, err = report.RenderMarkdownWithAssessment(*res, report.MarkdownOptions{GeneratedAt: start.At})
			if err == nil {
				data, err = report.AddComparison(data, *res, compareDetail(sc.comparison))
			}
		case "table":
			opts := topts
			if o.file != "" {
				opts = report.TableOptions{ShowInfo: topts.ShowInfo}
			}

			data, err = report.RenderTable(*res, opts)
			if err == nil {
				data, err = report.AddComparisonTable(data, *res, compareDetail(sc.comparison), opts)
			}
		case "sarif":
			files, d, code := renderSARIF(sf, res, stderr)
			if code != ExitOK {
				return nil, nil, code
			}

			diags = append(diags, d...)

			for _, f := range files {
				path := o.file
				if sf.sarif.split != "" {
					path = filepath.Join(sf.sarif.split, f.Name)
				}

				plan = append(plan, pending{path: path, out: report.Output{Format: "sarif", Data: f.Data, Findings: res.Findings}})
			}

			continue
		}

		if err != nil {
			return nil, nil, internalError(stderr, "the "+o.format+" output is invalid")
		}

		plan = append(plan, pending{path: o.file, out: report.Output{Format: o.format, Data: data, Findings: findings}})
	}

	return plan, diags, ExitOK
}

// renderSARIF renders res as SARIF files (scan-engine §6.1): one file,
// or one per unit with --sarif-split.
// compareDetail is what the Markdown comparison section needs beyond the
// comparison member; empty without --compare.
func compareDetail(c *baseline.Comparison) report.CompareDetail {
	if c == nil {
		return report.CompareDetail{}
	}

	return report.CompareDetail{New: c.NewFindings, NotAssessed: len(c.NotAssessed)}
}

func renderSARIF(sf *scanFlags, res *schema.Result, stderr io.Writer) ([]sarif.File, []schema.Diagnostic, int) {
	files, diags, err := sarif.Files(res, sarif.Options{
		Category: sf.sarif.category, IncludeUser: sf.sarif.includeUser, Split: sf.sarif.split != "",
	})
	if err != nil {
		return nil, nil, sarifExit(stderr, err)
	}

	return files, diags, ExitOK
}

// sarifExit reports an error of sarif.Files and returns its exit code
// (scan-engine §5.8, §6.1): more runs than fit in one file is a usage
// error (2); a file over 10 MB after gzip is a write error (3); anything
// else is an internal error (3). It runs before any output is written.
func sarifExit(stderr io.Writer, err error) int {
	switch {
	case errors.Is(err, sarif.ErrTooManyRuns):
		_, _ = fmt.Fprintln(stderr, "secruna scan: more than 20 SARIF runs do not fit in one file; use --sarif-split DIR to write one file per unit")
		return ExitUsage
	case errors.Is(err, sarif.ErrTooLarge):
		_, _ = fmt.Fprintln(stderr, "secruna scan: the SARIF output cannot be written: the file is over 10 MB after gzip; use --sarif-split DIR to write one file per unit")
		return ExitInternal
	case errors.Is(err, sarif.ErrUnitTooLarge):
		_, _ = fmt.Fprintln(stderr, "secruna scan: the SARIF output cannot be written: the file of one unit is over 10 MB after gzip; use --min-severity or --skip-rule to report fewer findings")
		return ExitInternal
	default:
		return internalError(stderr, "the SARIF output is invalid")
	}
}
