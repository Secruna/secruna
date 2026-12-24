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

// oneFileEach is the reason of a usage error for two outputs at one path.
const oneFileEach = "two outputs name one file; every --output and --write-baseline needs a FILE of its own"

// checkOutputFiles refuses two outputs at one path, where the later write
// would replace the earlier one, and a --write-baseline over the --baseline
// of the run, which would record findings that this run still reports as new.
func checkOutputFiles(sf *scanFlags) error {
	paths := []string{sf.writeBaseline}
	for _, o := range sf.outputs {
		paths = append(paths, o.file)
	}

	if sharePath(paths) {
		return usage(oneFileEach)
	}

	if sf.baseline != "" && sf.writeBaseline != "" {
		read, rerr := os.Stat(sf.baseline)
		write, werr := os.Stat(sf.writeBaseline)

		if sharePath([]string{sf.baseline, sf.writeBaseline}) || (rerr == nil && werr == nil && os.SameFile(read, write)) {
			return usage("--baseline and --write-baseline name one file; write the new baseline to another FILE")
		}
	}

	return nil
}

// sharePath reports whether two of the paths name one directory entry; ""
// (stdout, or a flag not given) is no path. Symbolic links are resolved in
// the directory only, because a write replaces a link and not its target.
func sharePath(paths []string) bool {
	seen := map[string]bool{}

	for _, p := range paths {
		if p == "" {
			continue
		}

		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}

		if dir, err := filepath.EvalSymlinks(filepath.Dir(p)); err == nil {
			p = filepath.Join(dir, filepath.Base(p))
		}

		if seen[p] {
			return true
		}

		seen[p] = true
	}

	return false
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
// stdout last. On a failed write every path is put back as it was before the
// run (replaced), so exit 3 leaves no partial result (scan-engine §5.8).
// Outputs go only to the paths the user named. It returns the exit code of
// the run and whether every output was written.
func writeOutputs(ctx context.Context, sf *scanFlags, sc *scanned, start engine.Start, exit, rulesCount int, stdout, stderr io.Writer, b Build) (int, bool) {
	res, err := assemble(sf, sc, start, exit, rulesCount, b)
	if err != nil {
		return internalError(stderr, "the result is invalid"), false
	}

	table := tableView{res: res, sc: sc}
	if sc.table != nil {
		if table.res, err = assemble(sf, sc.table, start, exit, rulesCount, b); err != nil {
			return internalError(stderr, "the result is invalid"), false
		}

		table.sc = sc.table
	}

	// JUnit failures follow --fail-on, not --min-severity: its result is
	// assembled the same way from the findings before the display filter.
	junit := res
	if slices.ContainsFunc(sf.outputs, func(o outputSpec) bool { return o.format == "junit" }) {
		unfiltered := *sc
		unfiltered.res.Findings, unfiltered.hidden = sc.junitFindings, 0

		if junit, err = assemble(sf, &unfiltered, start, exit, rulesCount, b); err != nil {
			return internalError(stderr, "the result is invalid"), false
		}
	}

	plan, diags, code := render(sf, &res, &junit, sc, table, start, stdout, stderr)
	if code != ExitOK {
		return code, false
	}

	if sf.writeBaseline != "" {
		meta := baseline.Meta{ToolVersion: trimV(b.Version), RulesVersion: rulesVersion}
		if !sf.deterministic {
			meta.CreatedAt = start.At
		}

		data, err := baseline.Encode(sc.current, meta)
		if err != nil {
			return internalError(stderr, "the baseline is invalid"), false
		}

		plan = append(plan, pending{path: sf.writeBaseline, out: report.Output{Format: "baseline", Data: data}})
	}

	// The names of the --sarif-split files are known only now.
	paths := make([]string, 0, len(plan))
	for _, p := range plan {
		paths = append(paths, p.path)
	}

	if sharePath(paths) {
		_, _ = fmt.Fprintln(stderr, "secruna scan: "+oneFileEach)
		return ExitUsage, false
	}

	// Files first, stdout last: stdout cannot be taken back.
	slices.SortStableFunc(plan, func(a, c pending) int { return cmp.Compare(boolInt(a.path == ""), boolInt(c.path == "")) })

	w := report.SafeWriter{Stdout: stdout, Stderr: stderr}

	var files replaced

	for _, p := range plan {
		late, err := writeOne(ctx, w, sf, p, &files)
		if err != nil {
			if !files.restore() {
				return internalError(stderr, "an output cannot be written, and an earlier file could not be put back; "+
					"look for it in a "+keptPrefix+"* directory beside the output"), false
			}

			return internalError(stderr, "an output cannot be written; no output was kept"), false
		}

		diags = append(diags, late...)
	}

	files.discard()

	for _, d := range diags {
		warn(sf, stderr, d.Code+": "+d.Message)
	}

	return lateExit(exit, diags, sf.strict), true
}

// writeOne writes one pending output; the --sarif-split directory is
// created first. What it replaces or creates is recorded in files.
func writeOne(ctx context.Context, w report.SafeWriter, sf *scanFlags, p pending, files *replaced) ([]schema.Diagnostic, error) {
	if p.path == "" {
		return w.ToStdout(ctx, p.out)
	}

	if sf.sarif.split != "" && filepath.Dir(p.path) == filepath.Clean(sf.sarif.split) {
		if err := files.mkdir(sf.sarif.split); err != nil {
			return nil, err
		}
	}

	if err := files.keep(p.path); err != nil {
		return nil, err
	}

	return w.ToFile(ctx, p.path, p.out)
}

// keptPrefix begins the name of the directory, beside an output, that holds
// the earlier file of that path until the run has written every output.
const keptPrefix = ".secruna-old-"

// replaced records what the writes of a run replace or create, so that a
// later failure can undo them.
type replaced struct {
	files []replacedFile
	dirs  []string // created directories, innermost first
}

// replacedFile is one output path; old is where its earlier file is kept, ""
// when there was none.
type replacedFile struct{ path, old string }

// keep records path before it is written. An earlier file stays in place
// under a second name until the write replaces it; a symbolic link, or a file
// on a file system without hard links, is moved aside instead. A directory or
// a device is refused.
func (r *replaced) keep(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		r.files = append(r.files, replacedFile{path: path})
		return nil
	}

	if err != nil {
		return fmt.Errorf("cli: read an output path: %w", err)
	}

	if !fi.Mode().IsRegular() && fi.Mode().Type() != fs.ModeSymlink {
		return errors.New("cli: an output path is neither a file nor a symbolic link")
	}

	dir, err := os.MkdirTemp(filepath.Dir(path), keptPrefix+"*")
	if err != nil {
		return fmt.Errorf("cli: keep an earlier output: %w", err)
	}

	old := filepath.Join(dir, "file")
	if !fi.Mode().IsRegular() || os.Link(path, old) != nil {
		if err := os.Rename(path, old); err != nil {
			_ = os.Remove(dir)
			return fmt.Errorf("cli: keep an earlier output: %w", err)
		}
	}

	r.files = append(r.files, replacedFile{path: path, old: old})

	return nil
}

// mkdir creates dir and records the directories that did not exist.
func (r *replaced) mkdir(dir string) error {
	var missing []string

	for d := filepath.Clean(dir); ; d = filepath.Dir(d) {
		if _, err := os.Stat(d); !errors.Is(err, fs.ErrNotExist) {
			break
		}

		missing = append(missing, d)
	}

	r.dirs = append(r.dirs, missing...)

	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("cli: create the --sarif-split directory: %w", err)
	}

	return nil
}

// restore puts every recorded path back and removes the created directories.
// It reports whether every path is back; an earlier file that is not stays in
// its keptPrefix directory.
func (r *replaced) restore() bool {
	ok := true

	for _, f := range r.files {
		if f.old == "" {
			if err := os.Remove(f.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				ok = false
			}

			continue
		}

		if err := os.Rename(f.old, f.path); err != nil {
			ok = false
			continue
		}

		_ = os.RemoveAll(filepath.Dir(f.old))
	}

	for _, d := range r.dirs {
		_ = os.Remove(d)
	}

	return ok
}

// discard removes the earlier files after every output was written.
func (r *replaced) discard() {
	for _, f := range r.files {
		if f.old != "" {
			_ = os.RemoveAll(filepath.Dir(f.old))
		}
	}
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
		Findings:    sc.res.Findings,
		Diagnostics: sc.res.Diagnostics,
		NotAssessed: sc.res.NotAssessed,
		Hidden:      sc.hidden,
		Suppressed:  sc.suppressed,
	}
	in.Paths, in.ConfigRoots = hostRoots(sf.scope, sc.roots)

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

	for _, u := range sc.res.Units {
		kind := "repository"
		if u.ID == engine.UserUnit || strings.HasPrefix(u.ID, engine.UserUnit+":") {
			kind = "user"
		}
		in.Units = append(in.Units, report.Unit{ID: u.ID, Kind: kind, FilesExamined: u.FilesExamined})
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
		units := make([]string, 0, len(sc.res.Units))
		for _, u := range sc.res.Units {
			units = append(units, u.ID)
		}

		if res.Assessment, err = assessment(res.Findings, units); err != nil {
			return schema.Result{}, err
		}
	}

	return res, nil
}

// hostRoots returns the host roots of this process for logical paths
// (scan-engine §5.3) and, when user files are scanned, the configuration
// roots for the inventory. A repository in the home directory is left to
// "~", so that a user file that names it still tells which one it is.
func hostRoots(scope string, units []report.UnitRoot) (report.PathMap, []report.ConfigRoot) {
	pm := report.PathMap{System: systemPaths(runtime.GOOS), KeepProject: true}

	r, err := paths.FromProcess()
	if err != nil {
		// Without a home directory the engine reads no user file.
		pm.Units = units
		return pm, nil
	}

	pm.Home = filepath.ToSlash(r.Home())
	for _, u := range units {
		if !strings.HasPrefix(u.Root+"/", pm.Home+"/") {
			pm.Units = append(pm.Units, u)
		}
	}

	clients := map[paths.RootName]string{
		paths.RootClaude: "claude-code", paths.RootCodex: "codex", paths.RootCopilot: "copilot",
		paths.RootCursorCLI: "cursor", paths.RootVSCodeUser: "vscode",
	}

	var roots []report.ConfigRoot

	for _, root := range r.Roots() {
		logical := r.Logical(root.Dir)
		if root.Var != "" {
			// The variable may name a parent of the root ($XDG_CONFIG_HOME/fish).
			below := strings.TrimPrefix(logical, "$"+root.Var)
			pm.Vars = append(pm.Vars, report.VarRoot{Var: root.Var, Root: strings.TrimSuffix(filepath.ToSlash(root.Dir), below)})
		}

		if id := clients[root.Name]; id != "" && scope != "repo" {
			roots = append(roots, report.ConfigRoot{Client: id, Root: logical, Variable: root.Var, Active: root.Active})
		}
	}

	return pm, roots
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

// assessment is the roll-up of --report assessment (scan-engine §6.4),
// from the reported findings: units, findings by severity, the top five
// rules with the units they affect, and the counts by severity per unit.
// The inventory parts of §6.4 (clients, MCP servers, workflows) are not
// built yet.
func assessment(findings []schema.Finding, units []string) (json.RawMessage, error) {
	type topRule struct {
		RuleID string `json:"rule_id"`
		Count  int    `json:"count"`
		Units  int    `json:"units"`
	}

	type perUnit struct {
		Unit       string          `json:"unit"`
		BySeverity baseline.Counts `json:"by_severity"`
	}

	var org baseline.Counts

	byUnit := map[string]*baseline.Counts{}
	for _, u := range units {
		byUnit[u] = &baseline.Counts{}
	}

	rules := map[string]*topRule{}
	ruleUnits := map[string]map[string]bool{}

	for _, f := range findings {
		if byUnit[f.Unit] == nil {
			byUnit[f.Unit] = &baseline.Counts{}
		}

		for _, c := range []*baseline.Counts{&org, byUnit[f.Unit]} {
			if err := addSeverity(c, f.Severity); err != nil {
				return nil, err
			}
		}

		if rules[f.RuleID] == nil {
			rules[f.RuleID], ruleUnits[f.RuleID] = &topRule{RuleID: f.RuleID}, map[string]bool{}
		}

		rules[f.RuleID].Count++
		ruleUnits[f.RuleID][f.Unit] = true
	}

	top := make([]topRule, 0, len(rules))
	for id, r := range rules {
		r.Units = len(ruleUnits[id])
		top = append(top, *r)
	}

	slices.SortFunc(top, func(a, b topRule) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), strings.Compare(a.RuleID, b.RuleID))
	})
	top = top[:min(len(top), 5)]

	per := make([]perUnit, 0, len(byUnit))
	for u, c := range byUnit {
		per = append(per, perUnit{Unit: u, BySeverity: *c})
	}

	slices.SortFunc(per, func(a, b perUnit) int {
		x, y := a.BySeverity, b.BySeverity
		return cmp.Or(cmp.Compare(y.Critical, x.Critical), cmp.Compare(y.High, x.High), cmp.Compare(y.Medium, x.Medium),
			cmp.Compare(y.Low, x.Low), strings.Compare(a.Unit, b.Unit))
	})

	raw, err := json.Marshal(map[string]any{
		"organisation": map[string]any{"units": len(byUnit), "by_severity": org, "top_rules": top},
		"per_unit":     per,
	})
	if err != nil {
		return nil, fmt.Errorf("cli: encode assessment: %w", err)
	}

	return raw, nil
}

func addSeverity(c *baseline.Counts, severity string) error {
	switch severity {
	case "critical":
		c.Critical++
	case "high":
		c.High++
	case "medium":
		c.Medium++
	case "low":
		c.Low++
	case "info":
		c.Info++
	default:
		return errors.New("cli: a finding has an unknown severity")
	}

	return nil
}

// tableView is what the table shows: the result of the run, or with
// --verbose the same result with its info findings.
type tableView struct {
	res schema.Result
	sc  *scanned
}

// render renders every output of the run into memory. It returns the
// pending writes and the diagnostics of the SARIF renderer, or an exit
// code: 2 for more SARIF runs than fit in one file, 3 for any other error.
//
// junit is the result with the findings that --min-severity hides; only
// the junit format reads it.
func render(sf *scanFlags, res, junit *schema.Result, sc *scanned, table tableView, start engine.Start, stdout, stderr io.Writer) ([]pending, []schema.Diagnostic, int) {
	specs, topts := outputSpecs(sf, stdout)

	var (
		plan  []pending
		diags []schema.Diagnostic
	)

	for _, o := range specs {
		var (
			data     []byte
			err      error
			findings = res.Findings
		)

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
			data, err = report.RenderMarkdown(*res, report.MarkdownOptions{GeneratedAt: start.At})
			if err == nil {
				data, err = report.AddComparison(data, *res, compareDetail(sc.comparison))
			}
		case "table":
			opts := topts
			if o.file != "" {
				opts = report.TableOptions{ShowInfo: topts.ShowInfo}
			}

			findings = table.res.Findings

			data, err = report.RenderTable(table.res, opts)
			if err == nil {
				data, err = report.AddComparisonTable(data, table.res, compareDetail(table.sc.comparison), opts)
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

// compareDetail is what the Markdown comparison section needs beyond the
// comparison member; empty without --compare.
func compareDetail(c *baseline.Comparison) report.CompareDetail {
	if c == nil {
		return report.CompareDetail{}
	}

	return report.CompareDetail{New: c.NewFindings, NotAssessed: len(c.NotAssessed)}
}

// renderSARIF renders res as SARIF files (scan-engine §6.1): one file,
// or one per unit with --sarif-split.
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
	default:
		return internalError(stderr, "the SARIF output is invalid")
	}
}
