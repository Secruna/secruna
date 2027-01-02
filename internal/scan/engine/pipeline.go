// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"bytes"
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
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/versions"
	"github.com/secruna/secruna/pkg/mcpid"
	"github.com/secruna/secruna/pkg/schema"
	builtin "github.com/secruna/secruna/rules"
)

// ErrUsage is returned by Scan when a PATH argument cannot be scanned: it
// does not exist, is no directory, lies in no git work tree, or shares its
// unit with another PATH. It also covers an unreadable explicit staged index
// or one supplied for multiple PATHs. Its text never carries the path. The caller exits
// with code 2 (scan-engine §5.8).
var ErrUsage = errors.New("engine: PATH cannot be scanned")

// ErrExcludePaths is returned by Scan when an entry of Options.ExcludePaths
// is not a glob the walker can compile, or the list exceeds a limit of the
// walker. The caller reports a configuration error and exits with code 2; the
// text never carries the pattern.
var ErrExcludePaths = errors.New("engine: walk.exclude_paths holds too many entries or a glob that is too long or malformed")

// errResolve is the internal error of a PATH that exists and is a directory
// but whose unit could not be resolved (an I/O or permission failure). Its
// text never carries the path; the caller exits with code 3 (FR-1.10).
var errResolve = errors.New("engine: PATH could not be resolved")

// The steps an internal error of Scan names (FailedStep). They are fixed
// texts, so that a caller can print them.
const (
	stepVersionRoots = "resolve the version exclusion roots"
	stepTable        = "compile the discovery table"
	stepWalk         = "walk the unit"
	stepRows         = "match the discovery rows"
	stepOpenRoot     = "open the unit root"
	stepUserRoots    = "resolve the user roots"
	stepUserWalk     = "discover the user unit"
	stepModel        = "model the unit"
	stepRules        = "evaluate the rules"
)

// stepError is an internal error of Scan and the step it happened in. The
// wrapped error may carry a path, so only the step is fit for output.
type stepError struct {
	step string
	err  error
}

func (e *stepError) Error() string { return "engine: " + e.step + ": " + e.err.Error() }

func (e *stepError) Unwrap() error { return e.err }

// inStep wraps err with the step it happened in; nil stays nil.
func inStep(step string, err error) error {
	if err == nil {
		return nil
	}

	return &stepError{step: step, err: err}
}

// FailedStep returns the step in which Scan failed with err, one of the fixed
// texts above, or "" when err names none. It never returns text of err.
func FailedStep(err error) string {
	if e, ok := errors.AsType[*stepError](err); ok {
		return e.step
	}

	return ""
}

// ResolveUnit resolves PATH p to its unit (discover.Resolve) and classifies a
// failure: an error wrapping ErrUsage when p does not exist, is no directory
// or lies in no git work tree; the context error when the run was cancelled;
// any other failure is an internal error.
func ResolveUnit(ctx context.Context, p string) (discover.Unit, error) {
	u, err := discover.Resolve(ctx, p)
	if err != nil {
		return discover.Unit{}, classifyResolve(ctx, p, err)
	}

	return u, nil
}

// classifyResolve maps a failure of discover.Resolve for PATH p. It never
// returns nil.
func classifyResolve(ctx context.Context, p string, err error) error {
	if ctx.Err() != nil {
		return fmt.Errorf("engine: %w", ctx.Err())
	}

	if errors.Is(err, discover.ErrNoUnit) || errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return ErrUsage
	}

	if fi, serr := os.Stat(p); serr == nil && !fi.IsDir() {
		return ErrUsage
	}

	return errResolve
}

// Options are the inputs of Scan besides the context.
type Options struct {
	// UserNodes supplies read-only user MCP context to a repository-only scan.
	// Nil means user scope was not scanned; an empty index means it was scanned.
	// Scope user and all always discover and report their own user unit, and
	// replace this index and UserUnparsed with that scan's evidence.
	UserNodes *model.Index
	// UserUnparsed lists user files that could not be assessed.
	UserUnparsed []rules.UnparsedFile
	// Paths are the PATH arguments; empty means the current directory
	// (FR-1.1).
	Paths []string
	// UnitID replaces the resolved id of the one PATH, for a work tree whose
	// id another work tree of the run has (scan-engine §2.6 item 3); the
	// result then carries duplicate_unit_id. "" keeps the resolved id.
	UnitID string
	// Home is the home directory that pkg/mcpid replaces by a token; "" when
	// unknown.
	Home string
	// Rules are the rules to run, in rule-id order.
	Rules []*rules.Rule
	// ExcludePaths is walk.exclude_paths of the unit's scan configuration:
	// doublestar globs over unit-relative paths that the repository walk
	// skips (scan-engine §2.5 step 4). A script, local action or reusable
	// workflow that a scanned file runs is read even below an excluded path.
	// The user unit ignores it.
	ExcludePaths []string
	// MaxFileBytes is walk.max_file_bytes of the unit's scan configuration:
	// it lowers, never raises, the repository walk's file limit; 0 keeps the
	// default. The user unit ignores it.
	MaxFileBytes int64
	// AllowLists are the allow-lists of the unit's scan configuration in the
	// form of its schema (scan-engine §7.1), read by in_config; the zero value
	// leaves every list unknown, so that a rule whose match needs one is not
	// assessed.
	AllowLists model.Value
	// UserAllowLists are AllowLists for the user unit: a repository must not
	// lower the findings of the user's own configuration.
	UserAllowLists model.Value
	// Scope is --scope: repo, user or all; "" is repo (FR-1.2).
	Scope string
	// MaxDepth is --max-depth, the depth of the work-tree search under a
	// PATH (scan-engine §2.6). The caller does that search and passes each work
	// tree it found in Paths; Scan itself does not search and ignores the value.
	MaxDepth int
	// Staged reads indexed repository content and excludes user scope (§2.8).
	Staged bool
	// GitIndexFile overrides the index for a single staged repository scan.
	// Empty uses the default index; non-staged scans ignore it. The caller
	// supplies GIT_INDEX_FILE so index selection does not read the environment.
	GitIndexFile string
	// DetectVersions enables the opt-in execution of scan-engine §1.3.
	DetectVersions bool
	// Detector is shared across units and must know every scanned root when
	// it first runs; a root it learns of later only withholds versions.
	Detector *versions.Detector
	// Feed is the selected known-bad feed (scan-engine §8.8); nil makes
	// the input feed unavailable, so SCN-503 is not assessed.
	Feed *rules.Feed
	// User injects the operating system, environment and file system of the
	// user unit; nil uses the process values. The CLI never sets it: it lets
	// a test scan the layouts of another operating system on any runner.
	User *UserEnv
	// ConfigChanged are the --config-changed paths (scan-engine §4.12),
	// given to the config_changed detector (SCN-710) of each repository unit.
	ConfigChanged []string
	// UnitLabel is --unit-label: the user unit id becomes user:<label>
	// (scan-engine §2.1); "" keeps user. The caller validates the form.
	UnitLabel string
	detected  []versions.Version
}

// UserEnv is the injected operating system and environment of the user
// unit (paths.Env) and the read-only file system its paths are read from. A
// link on a path is recorded when FS also resolves links (linkResolver);
// without that the link facts stay unknown.
type UserEnv struct {
	Env paths.Env
	FS  discover.UserFS
}

// userRoots resolves the roots of the user unit and returns the operating
// system it is scanned for: the injected one, or the process's.
func userRoots(opts Options) (*paths.Resolver, string, error) {
	if opts.User == nil {
		r, err := paths.FromProcess()
		return r, runtime.GOOS, err //nolint:wrapcheck // wrapped by the caller
	}
	if opts.User.FS == nil {
		return nil, "", errors.New("engine: an injected user environment needs a file system")
	}
	r, err := paths.New(opts.User.Env)
	return r, opts.User.Env.OS, err //nolint:wrapcheck // wrapped by the caller
}

// UserUnit is the id of the user unit (scan-engine §2.1).
const UserUnit = "user"

// userUnitID is the user unit id: user, or user:<label> with --unit-label.
func userUnitID(opts Options) string {
	if opts.UnitLabel == "" {
		return UserUnit
	}
	return UserUnit + ":" + opts.UnitLabel
}

// UnitResult is one scanned unit (units[] of the result).
type UnitResult struct {
	ID string
	// FilesExamined counts the regular files the walk visited, not only those
	// it read: in a repository every file not skipped or excluded, a candidate or
	// not (scan-engine §2.5); in the user unit, which looks up fixed locations
	// instead of walking the home, the files found there.
	FilesExamined int
}

// Result is the outcome of stages 1 to 5 for every unit. Findings carry the
// final severity; counts_for_fail_on is left to the caller, which knows
// --fail-on. The order of the lists is not significant: the report sorts.
type Result struct {
	Units       []UnitResult
	Findings    []schema.Finding
	Diagnostics []schema.Diagnostic
	NotAssessed []schema.NotAssessed
	// Complete is run.complete; false with IncompleteReason when part of the
	// requested scope was not scanned (scan-engine §5.8).
	Complete         bool
	IncompleteReason string
	// Kinds are the distinct node kinds modelled over every unit, sorted.
	Kinds []string
	// Nodes are the model nodes of every unit and ConfigFiles the
	// configuration files found, for the inventory (scan-engine §5.2).
	Nodes       []model.Node
	ConfigFiles []ConfigFile
	// Executed records absolute program paths with --version, once per run;
	// ExecutedPrograms holds the program name of each entry.
	Executed         []string
	ExecutedPrograms []string
	// Versions contains successfully detected versions, once per run.
	Versions []versions.Version
}

// ConfigFile is one configuration file that discovery found, read or not;
// it makes its client present in the inventory (FR-1.7).
type ConfigFile struct {
	Unit, Client, Scope, Path string
	AlsoReadBy                []string
}

// detailBuild is the not_assessed detail of a rule whose hits could not be
// turned into findings.
const detailBuild = "finding construction failed"

// Scan runs discover, parse, model, rules and finding construction over the
// PATH arguments (scan-engine §1.1, stages 1 to 5). It reads only: no
// scanned file is written or executed, and no link of a repository is
// followed out of its unit root (FR-1.20). A link of a user-scope file is
// followed wherever it leads and recorded as symlink_followed (§2.5). An
// error wraps ErrUsage for a bad PATH; any other error is an internal error,
// after which the caller writes no result; FailedStep names its step.
func Scan(ctx context.Context, opts Options) (Result, error) {
	if opts.Staged {
		if opts.GitIndexFile != "" && len(opts.Paths) > 1 {
			return Result{}, fmt.Errorf("%w: an explicit index requires one repository", ErrUsage)
		}
		opts.Scope, opts.UserNodes, opts.UserUnparsed = "repo", nil, nil
	}
	// The limit is process-wide: it replaces GOMEMLIMIT and stays installed
	// after Scan returns, on an error too.
	parse.SetMemoryLimit()
	parsers := newPool()
	defer parsers.close()
	opts.Rules = slices.Clone(opts.Rules)
	slices.SortFunc(opts.Rules, func(a, b *rules.Rule) int { return strings.Compare(a.ID, b.ID) })
	res := Result{Complete: true}
	kinds := map[string]bool{}
	user, userUnparsed := opts.UserNodes, opts.UserUnparsed

	// Scope user scans only the user unit: PATH arguments are not resolved.
	pathArgs := opts.Paths
	switch {
	case opts.Scope == "user":
		pathArgs = nil
	case len(pathArgs) == 0:
		pathArgs = []string{"."}
	}

	var units []discover.Unit

	for _, p := range pathArgs {
		u, err := ResolveUnit(ctx, p)
		if err != nil {
			return Result{}, err
		}

		if slices.ContainsFunc(units, func(o discover.Unit) bool { return o.ID == u.ID || o.Root == u.Root }) {
			return Result{}, fmt.Errorf("%w: two PATH arguments resolve to one unit", ErrUsage)
		}

		units = append(units, u)
	}

	if opts.UnitID != "" {
		if len(units) != 1 {
			return Result{}, fmt.Errorf("%w: a unit id requires one PATH", ErrUsage)
		}
		if units[0].ID != opts.UnitID {
			units[0].ID = opts.UnitID
			res.Diagnostics = append(res.Diagnostics, schemaDiagnostic(parse.NewDiagnostic(parse.CodeDuplicateUnitID, parse.Location{Unit: opts.UnitID}, "another work tree of the run has the same unit id")))
		}
	}

	roots := slices.Clone(pathArgs)
	for _, u := range units {
		roots = append(roots, u.Root)
	}

	if opts.DetectVersions && (opts.Scope == "user" || opts.Scope == "all") {
		r, _, err := userRoots(opts)
		if err != nil {
			return Result{}, inStep(stepVersionRoots, err)
		}
		for _, root := range r.Roots() {
			roots = append(roots, root.Dir)
		}
	}
	detect(ctx, &opts, roots, &res)

	// Scope user and all scan the user unit first, so that the repository
	// rules see its MCP entries (scope all). A supplied MCP index alone cannot
	// stand in for the user unit's findings, diagnostics and assessment records.
	if opts.Scope == "user" || opts.Scope == "all" {
		ru, err := scanUser(ctx, opts, &res, kinds, parsers)
		if err != nil {
			return Result{}, err
		}

		user, userUnparsed = model.NewIndex(model.NewIndex(ru.Nodes...).ByKind(parse.KindMCPServer)...), ru.Unparsed
	}

	if opts.Scope == "user" {
		res.Kinds = sortedKinds(kinds)
		sortResult(&res)
		return res, nil
	}

	if err := parallelUnits(ctx, units, opts, user, userUnparsed, parsers, &res, kinds); err != nil {
		return Result{}, err
	}

	res.Kinds = sortedKinds(kinds)
	sortResult(&res)

	return res, nil
}

// walked is one discovered candidate and the discovery row it matched.
type walked struct {
	discover.File

	row discover.Row
	// link is the symlink fact of the file node: linkNone, linkInside,
	// linkOutside or linkUnknown.
	link string
	// gha is the repository's Actions configuration; zero leaves the default permission Unknown.
	gha parse.GHAConfig
}

// The symlink facts of a file node (scan-engine §3.4). The model knows no
// value linkUnknown, which therefore leaves the field Unknown.
const (
	linkNone    = "none"
	linkInside  = "inside"
	linkOutside = "outside"
	linkUnknown = "unknown"
)

// repoLink is the symlink fact of a repository candidate. A link that was
// refused because it leaves the unit root or does not resolve is Unknown,
// never inside; the diagnostic symlink_outside_root records it.
func repoLink(f discover.File) string {
	switch {
	case !f.Symlink:
		return linkNone
	case f.LinkTarget == discover.LinkInside:
		return linkInside
	}

	return linkUnknown
}

// withDiscoveryRows binds each candidate to its model producers before modelling.
func withDiscoveryRows(files []discover.File, rowOf map[string]discover.Row) ([]walked, error) {
	out := make([]walked, 0, len(files))
	for _, f := range files {
		row, ok := rowOf[f.Pattern.Client+"\x00"+f.Pattern.Path]
		if !ok || len(row.Nodes) == 0 {
			return nil, errors.New("engine: discovery candidate has no model producer")
		}
		out = append(out, walked{File: f, row: row, link: repoLink(f)})
	}
	return out, nil
}

// repoPatterns returns the candidate patterns a repository unit is walked
// with, the read rows of the repository base, and the discovery row of each
// pattern by client and path.
func repoPatterns() ([]discover.Pattern, map[string]discover.Row) {
	var (
		patterns []discover.Pattern
		rowOf    = map[string]discover.Row{}
	)

	for _, r := range discover.Table() {
		if r.Base != discover.BaseRepo || r.NotRead != "" {
			continue
		}

		for _, p := range discover.RepoPatterns([]discover.Row{r}) {
			if _, dup := rowOf[p.Client+"\x00"+p.Path]; !dup {
				patterns, rowOf[p.Client+"\x00"+p.Path] = append(patterns, p), r
			}
		}
	}

	return patterns, rowOf
}

// scanUnit runs stages 1 to 5 for one repository unit and appends to res.
// user is the user unit's MCP index (nil when the scope has no user unit).
func scanUnit(ctx context.Context, u discover.Unit, opts Options, user *model.Index, userUnparsed []rules.UnparsedFile, res *Result, kinds map[string]bool, parsers *workPool) error {
	indexPath := ""
	if opts.Staged {
		indexPath = opts.GitIndexFile
	}
	idx := gitindex.LoadFile(ctx, u.Root, indexPath)
	if indexPath != "" && idx.State != gitindex.StateRead {
		return fmt.Errorf("%w: staged index cannot be read", ErrUsage)
	}

	patterns, rowOf := repoPatterns()

	// The exclusions alone first, so that a malformed one is a configuration
	// error and not a fault of the discovery table.
	if _, err := discover.NewWalker(discover.WalkConfig{Patterns: []discover.Pattern{}, ExcludePaths: opts.ExcludePaths}); err != nil {
		return ErrExcludePaths
	}

	w, err := discover.NewWalker(discover.WalkConfig{Patterns: patterns, ExcludePaths: opts.ExcludePaths, MaxFileBytes: opts.MaxFileBytes, Tracked: idx.Tracked})
	if err != nil {
		return inStep(stepTable, err)
	}

	wr, err := w.WalkWithLinks(ctx, u)
	if err != nil {
		return inStep(stepWalk, err)
	}

	root, err := os.OpenRoot(u.Root)
	if err != nil {
		return inStep(stepOpenRoot, err)
	}

	defer func() { _ = root.Close() }()

	read := readUnder(root)
	if opts.Staged {
		read = workingRegular(root, read)
		if wr, err = stagedWalk(ctx, w, u, idx, wr, read); err != nil {
			return inStep(stepWalk, err)
		}
	}

	addWalk(res, u.ID, wr)

	files, err := withDiscoveryRows(wr.Files, rowOf)
	if err != nil {
		return inStep(stepRows, err)
	}

	ui := parse.UnitInput{ID: u.ID, Kind: "repository", OS: runtime.GOOS, Mode: "local", Environment: environment(), Tracked: idx.Tracked}
	var refused refusals
	if opts.Staged {
		ui.Mode = "staged"
		read = readStaged(ctx, w, u, idx, read, &refused)
	}
	ui.CodeownersFile, ui.Codeowners = codeowners(files)
	ru, err := modelUnit(ctx, ui, files, mcpid.Context{Home: opts.Home, Workspace: u.Root}, parse.TrustEnv{Home: opts.Home}, read, res, parsers)
	if err != nil {
		return inStep(stepModel, err)
	}
	addRefusals(res, u.ID, wr.Diagnostics, refused.codes)
	ru.Workspace, ru.UserNodes, ru.UserUnparsed, ru.Facts, ru.Feed = u.Root, user, userUnparsed, runFacts(opts), opts.Feed
	ru.ConfigChanged = opts.ConfigChanged
	ru.Facts.Inputs = append(ru.Facts.Inputs, "local_filesystem")
	// git_index only for a read index: missing or unreadable stays
	// git_state_unknown (scan-engine §2.7, §4.15(b)).
	if idx.State == gitindex.StateRead {
		ru.Facts.Inputs = append(ru.Facts.Inputs, "git_index")
	}
	// codeowners only for a CODEOWNERS file that was read and parsed: a unit
	// without one stays rule_skipped (scan-engine §4.4).
	if ui.Codeowners != nil {
		ru.Facts.Inputs = append(ru.Facts.Inputs, "codeowners")
	}
	applyVersions(ru.Nodes, opts.detected)

	scope := "repo"
	if user != nil {
		scope = "all"
	}

	return inStep(stepRules, runRulesWith(ctx, opts.Rules, ru, opts.AllowLists, scope, res, kinds, parsers))
}

// scanUser discovers, models and evaluates the user unit: the user,
// local, managed and system locations of the discovery table under the
// roots of internal/platform/paths (scan-engine §2.1, §2.4). User-scope
// links are followed and recorded as symlink_followed (§2.5).
func scanUser(ctx context.Context, opts Options, res *Result, kinds map[string]bool, parsers *workPool) (rules.Unit, error) {
	unit := userUnitID(opts)
	r, goos, err := userRoots(opts)
	if err != nil {
		return rules.Unit{}, inStep(stepUserRoots, err)
	}

	for _, d := range r.Diagnostics() {
		res.Diagnostics = append(res.Diagnostics, schema.Diagnostic{Code: d.Code, Class: d.Class, Unit: unit, Key: d.Key, Message: d.Message})
	}

	rows := discover.Table()

	links := newLinkFS(r)
	if opts.User != nil {
		links = newInjectedLinkFS(r, opts.User.FS, goos)
	}

	wr, err := discover.WalkUserFS(ctx, links, r, goos, rows)
	if err != nil {
		return rules.Unit{}, inStep(stepUserWalk, err)
	}

	addWalk(res, unit, wr.WalkResult)

	for _, na := range wr.NotAssessedRecords {
		res.NotAssessed = append(res.NotAssessed, schema.NotAssessed{Unit: unit, Reason: na.Reason, Detail: na.Detail})
	}

	rowOf := map[string]discover.Row{}

	for _, row := range rows {
		if p := row.Path.For(goos); p != "" && row.Base != discover.BaseRepo {
			if key := row.Client + "\x00" + string(row.Base) + "/" + p; rowOf[key].Client == "" {
				rowOf[key] = row
			}
		}
	}

	files, err := withDiscoveryRows(wr.Files, rowOf)
	if err != nil {
		return rules.Unit{}, inStep(stepRows, err)
	}

	for i, f := range files {
		// A path that no access resolved, and every path of an injected file
		// system that cannot resolve links, has no fact.
		fact, noted := links.facts[f.Path]
		if !noted {
			fact = linkUnknown
		}

		files[i].link = fact
		if fact == linkInside || fact == linkOutside {
			d := parse.NewDiagnostic(parse.CodeSymlinkFollowed, parse.Location{Unit: unit, Path: f.Path}, "")
			res.Diagnostics = append(res.Diagnostics, schemaDiagnostic(d))
		}
	}

	// Trust paths are probed on the process file system only.
	probe := func(ctx context.Context, p string) parse.TrustProbe {
		if opts.User != nil {
			return parse.TrustProbe{Unknown: discover.ReasonUnsupportedInMode}
		}
		return parse.TrustProbe(discover.ProbeTrustPath(ctx, discover.Scope(opts.Scope), p))
	}

	env := environment()
	if opts.User != nil {
		env = parse.Environment(func(string) string { return "" }, func(p string) bool {
			_, err := opts.User.FS.Lstat(p)
			return err == nil
		})
	}

	ui := parse.UnitInput{ID: unit, Kind: "user", OS: goos, Mode: "local", Environment: env}
	ru, err := modelUnit(ctx, ui, files, mcpid.Context{Home: r.Home()}, parse.TrustEnv{Home: r.Home(), Probe: probe}, nil, res, parsers)
	if err != nil {
		return rules.Unit{}, inStep(stepModel, err)
	}

	ru.Facts, ru.Feed = runFacts(opts), opts.Feed
	ru.Facts.Inputs = append(ru.Facts.Inputs, "local_filesystem")
	applyVersions(ru.Nodes, opts.detected)

	return ru, inStep(stepRules, runRulesWith(ctx, opts.Rules, ru, opts.UserAllowLists, opts.Scope, res, kinds, parsers))
}

// addWalk records a unit's walk: its unit entry, diagnostics and, for a
// walk cut short by a limit, the incomplete run (fail closed).
func addWalk(res *Result, unit string, wr discover.WalkResult) {
	res.Units = append(res.Units, UnitResult{ID: unit, FilesExamined: wr.FilesExamined})

	for _, d := range wr.Diagnostics {
		res.Diagnostics = append(res.Diagnostics, schemaDiagnostic(parse.NewDiagnostic(parse.Code(d.Code), parse.Location{Unit: unit, Path: d.Path}, "")))
	}

	if !wr.Complete {
		res.Complete, res.IncompleteReason = false, wr.IncompleteReason
		res.NotAssessed = append(res.NotAssessed, schema.NotAssessed{Unit: unit, Reason: wr.NotAssessed})
	}
}

// addRefusals records the refusals of auxiliary files that the walk of the
// unit has not already reported for the same file as a candidate.
func addRefusals(res *Result, unit string, walk []discover.WalkDiagnostic, codes map[string]string) {
	for p, code := range codes {
		if !slices.ContainsFunc(walk, func(d discover.WalkDiagnostic) bool { return d.Path == p && d.Code == code }) {
			res.Diagnostics = append(res.Diagnostics, schemaDiagnostic(parse.NewDiagnostic(parse.Code(code), parse.Location{Unit: unit, Path: p}, "")))
		}
	}
}

// linkResolver is the part of a user file system that resolves the links on a
// path, as filepath.EvalSymlinks does. Both paths are absolute, in the
// separators of the operating system being scanned.
type linkResolver interface {
	EvalSymlinks(name string) (string, error)
}

// processFS is the file system of the process. Lstat reports the link
// target, as discover.UserFS requires.
type processFS struct{}

func (processFS) ReadDir(name string, n int) ([]fs.DirEntry, error) {
	d, err := os.Open(filepath.Clean(name))
	if err != nil {
		return nil, err //nolint:wrapcheck // the walker classifies fs errors
	}

	defer func() { _ = d.Close() }()

	return d.ReadDir(n) //nolint:wrapcheck // the walker classifies fs errors
}

func (processFS) Lstat(name string) (fs.FileInfo, error) {
	return os.Stat(name) //nolint:wrapcheck // the walker classifies fs errors
}

func (processFS) Open(name string) (io.ReadCloser, error) {
	f, err := os.Open(filepath.Clean(name))
	if err != nil {
		return nil, err //nolint:wrapcheck // the walker classifies fs errors
	}

	return f, nil
}

func (processFS) EvalSymlinks(name string) (string, error) {
	return filepath.EvalSymlinks(name) //nolint:wrapcheck // a path that does not resolve has no fact
}

// linkFS is the file system of the user unit (discover.UserFS). It
// follows links and notes, while a file is looked up and opened, whether its
// path went through one and where that led, so the record describes the
// access itself.
type linkFS struct {
	discover.UserFS

	r *paths.Resolver
	// local gives a path of the scanned system the separators of the process,
	// so that path/filepath can take it apart, and eval resolves the links on
	// a local path. A nil eval leaves every fact unknown.
	local func(string) string
	eval  func(string) (string, error)
	// dirs are the directories a user file is located from: the home
	// directory and each relocated root.
	dirs []linkDir
	// facts holds the symlink fact of each logical path that was reached:
	// linkNone, linkInside or linkOutside.
	facts map[string]string
}

// linkDir is a directory that holds user files and the base below which a
// link on their path counts. The base of a relocated root is its parent, so
// that the root itself may be the link; it applies to files of that root only.
type linkDir struct{ dir, base string }

// newLinkFS is the linkFS of the process file system.
func newLinkFS(r *paths.Resolver) *linkFS {
	return linkFSOf(r, processFS{}, func(p string) string { return p }, processFS{}.EvalSymlinks)
}

// newInjectedLinkFS is the linkFS of an injected file system of goos, which
// need not be the operating system of the process.
func newInjectedLinkFS(r *paths.Resolver, fsys discover.UserFS, goos string) *linkFS {
	local, scanned := filepath.FromSlash, filepath.ToSlash
	if goos == "windows" {
		local = func(p string) string { return filepath.FromSlash(strings.ReplaceAll(p, `\`, "/")) }
		scanned = func(p string) string { return strings.ReplaceAll(filepath.ToSlash(p), "/", `\`) }
	}

	var eval func(string) (string, error)
	if res, ok := fsys.(linkResolver); ok {
		eval = func(p string) (string, error) {
			target, err := res.EvalSymlinks(scanned(p))
			return local(target), err //nolint:wrapcheck // a path that does not resolve has no fact
		}
	}

	return linkFSOf(r, fsys, local, eval)
}

func linkFSOf(r *paths.Resolver, fsys discover.UserFS, local func(string) string, eval func(string) (string, error)) *linkFS {
	home := local(r.Home())
	l := &linkFS{UserFS: fsys, r: r, local: local, eval: eval, dirs: []linkDir{{home, home}}, facts: map[string]string{}}

	for _, root := range r.Roots() {
		if root.Var != "" {
			dir := local(root.Dir)
			l.dirs = append(l.dirs, linkDir{dir, filepath.Dir(dir)})
		}
	}

	return l
}

func (l *linkFS) Lstat(name string) (fs.FileInfo, error) {
	fi, err := l.UserFS.Lstat(name)
	if err == nil {
		l.note(name)
	}

	return fi, err //nolint:wrapcheck // the walker classifies fs errors
}

func (l *linkFS) Open(name string) (io.ReadCloser, error) {
	f, err := l.UserFS.Open(name)
	if err != nil {
		return nil, err //nolint:wrapcheck // the walker classifies fs errors
	}

	l.note(name)

	return f, nil
}

// note records the symlink fact of name: whether a link lies below the
// outermost base it is located from, and whether the target stays below a
// directory it is located from or below the home directory. A file outside
// all of them (a system file) is judged by its own name and directory only,
// because a system directory may be a link by design. Of several accesses the
// one that led furthest counts; a path that does not resolve adds nothing.
func (l *linkFS) note(name string) {
	if l.eval == nil {
		return
	}

	logical := l.r.Logical(name)
	name = l.local(name)
	base, rest := filepath.Dir(name), filepath.Base(name)

	var within []linkDir

	for _, d := range l.dirs {
		if in, err := filepath.Rel(d.dir, name); err != nil || !filepath.IsLocal(in) {
			continue
		}

		within = append(within, d)

		if rel, err := filepath.Rel(d.base, name); err == nil && len(rel) > len(rest) {
			base, rest = d.base, rel
		}
	}

	if within == nil {
		within = []linkDir{{base, base}}
	} else {
		home := l.local(l.r.Home())
		within = append(within, linkDir{home, home})
	}

	realBase, err := l.eval(base)
	if err != nil {
		return
	}

	target, err := l.eval(name)
	if err != nil {
		return
	}

	fact := linkNone
	if target != filepath.Join(realBase, rest) {
		fact = linkOutside
		if slices.ContainsFunc(within, func(d linkDir) bool { return d.holds(target, l.eval) }) {
			fact = linkInside
		}
	}

	if old := l.facts[logical]; old == "" || old == linkNone || fact == linkOutside {
		l.facts[logical] = fact
	}
}

// holds reports whether the resolved path target is below d.dir. Only links
// at or above d.base are followed: a relocated root that is itself a link
// does not hold its target.
func (d linkDir) holds(target string, eval func(string) (string, error)) bool {
	realBase, err := eval(d.base)
	if err != nil {
		return false
	}

	below, err := filepath.Rel(d.base, d.dir)
	if err != nil {
		return false
	}

	rel, err := filepath.Rel(filepath.Join(realBase, below), target)

	return err == nil && filepath.IsLocal(rel)
}

// modelUnit runs every model producer over the unit's candidates (stage 3,
// scan-engine §3.4). A candidate that was not read is unparsed for the
// kinds of its row other than file. Producer diagnostics go to res.
func modelUnit(ctx context.Context, ui parse.UnitInput, files []walked, ids mcpid.Context, trust parse.TrustEnv, read func(string, int64) ([]byte, error), res *Result, parsers *workPool) (rules.Unit, error) {
	ru := rules.Unit{ID: ui.ID}
	var facts []model.Member
	for _, f := range []struct{ key, value string }{{"environment", ui.Environment}, {"os", ui.OS}, {"mode", ui.Mode}} {
		if f.value != "" {
			facts = append(facts, model.Member{Key: f.key, Value: model.NewString(f.value, "", model.Loc{})})
		}
	}
	ru.Scan = model.NewMap(facts, model.Loc{})

	for _, f := range files {
		fi := parse.FileInput{
			Path: f.Path, Client: f.Pattern.Client, Scope: model.Scope(f.Pattern.Scope), Format: f.Pattern.Format,
			Size: f.Size, AlsoReadBy: f.Pattern.AlsoReadBy, Keys: f.row.Keys, Symlink: f.link,
		}

		// A found file makes its client present even when it was refused or
		// unread; the refusal stays a diagnostic and an unparsed record.
		res.ConfigFiles = append(res.ConfigFiles, ConfigFile{Unit: ui.ID, Client: f.Pattern.Client, Scope: string(f.Pattern.Scope), Path: f.Path, AlsoReadBy: f.Pattern.AlsoReadBy})
		if f.Refused != "" || f.Unread || f.Content == nil {
			kinds := slices.DeleteFunc(slices.Clone(f.row.Nodes), func(k string) bool { return k == parse.KindFile })
			ru.Unparsed = append(ru.Unparsed, rules.UnparsedFile{Path: f.Path, Kinds: kinds})
		} else {
			fi.Parsed, fi.Settings, fi.Data = true, slices.Contains(f.row.Nodes, parse.KindSettings), f.Content
		}

		ui.Files = append(ui.Files, fi)
	}

	add := func(p parse.Produced) {
		ru.Nodes = append(ru.Nodes, p.Nodes...)
		for _, d := range p.Diagnostics {
			res.Diagnostics = append(res.Diagnostics, schemaDiagnostic(d))
		}

		for _, up := range p.Unparsed {
			ru.Unparsed = append(ru.Unparsed, rules.UnparsedFile{Path: up.Path, Kinds: up.Kinds})
		}
	}

	candidates, err := candidateModels(ctx, parsers, ui, files, ids, trust, read)
	if err != nil {
		return rules.Unit{}, err
	}
	ru.Nodes = unitHeaders(ctx, ui, candidates)
	if len(candidates) != len(files) {
		return rules.Unit{}, errors.New("engine: model candidates do not match files")
	}
	for i, f := range files {
		file := &candidates[i][phaseFile]
		// Permissions derive from the settings document. A failed settings
		// parse (or a missing document) cannot mean an empty permission set.
		if slices.Contains(f.row.Nodes, parse.KindPermissionRule) {
			unparsed := slices.ContainsFunc(file.Unparsed, func(up parse.Unparsed) bool {
				return slices.Contains(up.Kinds, parse.KindSettings)
			})
			for _, n := range file.Nodes {
				if n.Kind == parse.KindSettings {
					_, status := n.Root().Get("doc")
					unparsed = unparsed || status != model.StatusFound
				}
			}
			if unparsed {
				file.Unparsed = append(file.Unparsed, parse.Unparsed{Unit: ui.ID, Path: f.Path, Kinds: []string{parse.KindPermissionRule}})
			}
		}
		file.Nodes = slices.DeleteFunc(file.Nodes, func(n model.Node) bool {
			return n.Kind == parse.KindUnit || n.Kind == parse.KindClient
		})
	}

	// Commands may follow scripts and consume nodes from multiple files. Keep
	// that unit-wide phase together, still on the shared parser pool. The nodes
	// enter the unit phase by phase, as one pass over the whole unit produces
	// them: evidence and hit order inside a rule may follow node order.
	err = parsers.run(ctx, 1, func(int) error {
		pctx, cancel := parse.WithParseBudget(ctx)
		defer cancel()
		for phase := range phaseCount {
			for _, c := range candidates {
				add(c[phase])
			}
		}
		cmds := parse.ModelCommands(pctx, ui, parse.CommandInput{Nodes: slices.Clone(ru.Nodes), ReadFile: read})
		cmds.Nodes = (&rules.Patterns{}).Annotate(cmds.Nodes)
		add(cmds)
		return nil
	})
	if err != nil {
		return rules.Unit{}, err
	}

	return ru, nil
}

// runRules is runRulesWith without a scan configuration.
func runRules(ctx context.Context, rs []*rules.Rule, ru rules.Unit, scope string, res *Result, kinds map[string]bool, p *workPool) error {
	return runRulesWith(ctx, rs, ru, model.Value{}, scope, res, kinds, p)
}

// runRulesWith evaluates the rules over one modelled unit (stages 4 and 5)
// with the allow-lists of its scan configuration (Options.AllowLists). The
// rules are independent until combined_with, so each is scored as one job on
// the shared pool p, which bounds the workers of the whole scan; the unit is
// only read. The results are merged in rule order, so the output does not
// depend on the number of workers (TestRunRulesSpreadsRulesOverThePool). A
// rule that fails or panics fails the unit: nothing is appended to res.
func runRulesWith(ctx context.Context, rs []*rules.Rule, ru rules.Unit, lists model.Value, scope string, res *Result, kinds map[string]bool, p *workPool) error {
	facts := slices.DeleteFunc(slices.Clone(ru.Scan.Members()), func(m model.Member) bool { return m.Key == "scope" })
	facts = append(facts, model.Member{Key: "scope", Value: model.NewString(scope, "", model.Loc{})})
	ru.Scan = model.NewMap(facts, model.Loc{})
	ru.Facts.Scopes = scannedScopes(scope)
	ru.Roots = model.NewRoots(ru.Nodes)

	// combined_with runs after all rules of the unit (scan-engine §4.6
	// step 5), so findings of different rules in one job cross-reference.
	type ruleResult struct {
		scored      []Scored
		notAssessed []schema.NotAssessed
	}

	out := make([]ruleResult, len(rs))
	if err := p.run(ctx, len(rs), func(i int) error {
		var err error
		out[i].scored, out[i].notAssessed, err = scoreRule(ctx, rs[i], ru.ID, ru, lists)
		return err
	}); err != nil {
		return err
	}

	for _, n := range ru.Nodes {
		kinds[n.Kind] = true
	}
	res.Nodes = append(res.Nodes, ru.Nodes...)

	var scored []Scored
	for i, r := range rs {
		findings, notAssessed := out[i].scored, out[i].notAssessed
		scored = append(scored, findings...)
		res.NotAssessed = append(res.NotAssessed, notAssessed...)

		for _, na := range notAssessed {
			if na.Reason == rules.DiagDetectorError {
				res.Diagnostics = append(res.Diagnostics, schema.Diagnostic{Code: rules.DiagDetectorError, Class: "error", Unit: ru.ID, RuleID: r.ID, Message: "detector failed"})
			}
			if code, message := modelDiagnostic(na.Detail); code != "" {
				// The model keeps this input Unknown. Preserve strict failure
				// without reporting missing input as a detector crash.
				res.Diagnostics = append(res.Diagnostics, schema.Diagnostic{
					Code: string(code), Class: "error", Unit: ru.ID, RuleID: r.ID, Path: na.Path, Message: message,
				})
			}
		}
	}

	findings, err := finishFindings(scored)
	if err != nil {
		return err
	}

	res.Findings = append(res.Findings, findings...)

	return nil
}

// scannedScopes returns the scopes a run with --scope scope scans, for the
// requires block of a rule (scan-engine §4.2); an unknown scope scans
// none, so a rule that requires a scope is not assessed (fail closed).
func scannedScopes(scope string) []string {
	switch scope {
	case "repo", "user":
		return []string{scope}
	case "all":
		return []string{"repo", "user"}
	}

	return nil
}

// runFacts are the run facts of the requires blocks: detect_versions only
// with the flag, so that a rule needing it (SCN-707) is otherwise
// requires_flag (scan-engine §4.2).
func runFacts(opts Options) rules.Facts {
	var f rules.Facts
	if opts.DetectVersions {
		f.Flags = append(f.Flags, "detect_versions")
	}

	if opts.Feed != nil {
		f.Inputs = append(f.Inputs, "feed")
	}

	return f
}

// maxDiagMessage is the longest diagnostic message (secruna.scan/v1).
const maxDiagMessage = 500

// NewDetector returns the detector of one run, which refuses every program
// inside roots: each PATH argument and unit root that the caller resolved
// (SEC-13). The engine adds the roots it resolves itself.
func NewDetector(roots ...string) *versions.Detector {
	return versions.NewDetector(versions.Options{Roots: roots})
}

// detect runs the client version detection when DetectVersions is set and
// records the programs run, the versions, one binary_untrusted_location
// warning per program refused for its location (scan-engine §1.3) and one
// client_version_unknown warning per other program that gave no version. A
// later scan with the same Detector gets the cached versions, less those its
// own roots rule out, each with a binary_untrusted_location warning.
func detect(ctx context.Context, opts *Options, roots []string, res *Result) {
	if !opts.DetectVersions {
		return
	}

	d := opts.Detector
	if d == nil {
		d = versions.NewDetector(versions.Options{})
	}

	vr, first := d.Detect(ctx, roots...)
	opts.detected = vr.Versions

	// The path is quoted, so that --deterministic replaces all of a path that
	// holds a space.
	warn := func(code, program, path, outcome string) {
		msg := program + ` at "` + path + `" ` + outcome
		if len(msg) > maxDiagMessage {
			msg = strings.ToValidUTF8(msg[:maxDiagMessage], "")
		}

		res.Diagnostics = append(res.Diagnostics, schema.Diagnostic{Code: code, Class: "warning", Message: msg})
	}

	for _, w := range vr.Withheld {
		warn(versions.DiagUntrusted, w.Program, w.Path, "was run before a scanned root was known; its version is not used: "+w.Reason)
	}

	if !first {
		return
	}

	res.Executed, res.ExecutedPrograms, res.Versions = vr.Executed, vr.Ran, vr.Versions

	for _, r := range vr.Refused {
		warn(versions.DiagUntrusted, r.Program, r.Path, "was not run: "+r.Reason)
	}

	for _, f := range vr.Failed {
		warn(versions.DiagUnknown, f.Program, f.Path, "gave no version: "+f.Reason)
	}
}

// codeowners returns the CODEOWNERS file the walk selected and its rules
// (nil when it was not read), or "" when there is none.
func codeowners(files []walked) (string, *parse.Codeowners) {
	for _, f := range files {
		if path.Base(f.Path) != "CODEOWNERS" {
			continue
		}

		if f.Content == nil {
			return f.Path, nil
		}

		// Over the size or rule limits the file stays unread: ownership is
		// unknown, never "not owned".
		c, ok := parse.ReadCodeowners(f.Content)
		if !ok {
			return f.Path, nil
		}

		return f.Path, c
	}

	return "", nil
}

// readUnder reads at most limit+1 bytes of a unit-relative file through the
// unit root; the command and step producers follow local files with it.
func readUnder(root *os.Root) func(string, int64) ([]byte, error) {
	return func(name string, limit int64) ([]byte, error) {
		f, err := root.Open(filepath.FromSlash(name))
		if err != nil {
			return nil, fmt.Errorf("engine: open %w", err)
		}

		defer func() { _ = f.Close() }()

		data, err := io.ReadAll(io.LimitReader(f, limit+1))
		if err != nil {
			return nil, fmt.Errorf("engine: read %w", err)
		}

		return data, nil
	}
}

// environment is the unit environment of scan-engine §3.4 from the
// container marker files only: the engine reads no environment variable,
// so ci is not detected here.
func environment() string {
	return parse.Environment(func(string) string { return "" }, func(p string) bool {
		_, err := os.Lstat(p)
		return err == nil
	})
}

func sortedKinds(kinds map[string]bool) []string {
	out := make([]string, 0, len(kinds))
	for k := range kinds {
		out = append(out, k)
	}

	slices.Sort(out)

	return out
}

// mcpCommandsUnparsed marks a parser-refused MCP file (unparsed for
// mcp_server but not command) unparsed for command too, for a command rule
// whose subject file filter does not leave the file out (SCN-701): its
// executable commands are unknown. Other rules see the list unchanged.
func mcpCommandsUnparsed(r *rules.Rule, in []rules.UnparsedFile) []rules.UnparsedFile {
	sel := r.Match.Selector
	if sel == nil || !slices.Contains(sel.Subject.Kind.Values, parse.KindCommand) {
		return in
	}
	// A filter that does not decode leaves files empty: every MCP file counts (fail closed).
	var files rules.OneOrMany
	if data := sel.Subject.Filter["file"]; len(data) > 0 && json.Unmarshal(data, &files) != nil {
		files = rules.OneOrMany{}
	}
	out := slices.Clone(in)
	for i, f := range out {
		if slices.Contains(f.Kinds, parse.KindMCPServer) && !slices.Contains(f.Kinds, parse.KindCommand) &&
			(len(files.Values) == 0 || slices.Contains(files.Values, f.Path)) {
			out[i].Kinds = append(slices.Clone(f.Kinds), parse.KindCommand)
		}
	}
	return out
}

// runRule evaluates one rule in one unit and builds its findings with the
// final severity (stages 4 and 5); it is the single-rule form of runRules.
func runRule(ctx context.Context, r *rules.Rule, unit string, ru rules.Unit) ([]schema.Finding, []schema.NotAssessed, error) {
	scored, na, err := scoreRule(ctx, r, unit, ru, model.Value{})
	if err != nil {
		return nil, nil, err
	}

	out, err := finishFindings(scored)

	return out, na, err
}

// finishFindings runs combined_with over the scored findings of one unit and
// converts them to records with their related[] cross-references.
func finishFindings(scored []Scored) ([]schema.Finding, error) {
	finals, err := Combine(scored)
	if err != nil {
		return nil, err
	}

	out := make([]schema.Finding, 0, len(finals))
	for _, f := range finals {
		sf, err := schemaFinding(f.Finding)
		if err != nil {
			return nil, err
		}

		for _, related := range f.Related {
			sf.Related = append(sf.Related, schema.Related(related))
		}

		out = append(out, sf)
	}

	return out, nil
}

func nodeValue(n model.Node, key string) model.Value { v, _ := n.Root().Get(key); return v }

// GroupOf returns the known model identities of a node for combined_with
// grouping: workflow, job, step index and MCP server. Missing or Unknown
// metadata stays empty, so the finding is in no group that needs it.
func GroupOf(n model.Node) Group {
	text := func(key string) string { s, _ := nodeValue(n, key).Str(); return s }
	g := Group{Workflow: text("workflow"), Job: text("job"), Server: text("server")}
	if n.Kind == parse.KindJob {
		g.Job = text("id")
	}
	if i, ok := nodeValue(n, "index").Int(); ok && i >= 0 {
		g.Step = strconv.FormatInt(i, 10)
	}
	return g
}

// scoreRule evaluates one rule in one unit and builds and scores its
// findings (stages 4 and 5, steps 1 to 4 of §4.6), leaving combined_with to
// finishFindings. A rule whose hits cannot all be built is not assessed for
// the unit, and yields no finding (fail closed).
func scoreRule(ctx context.Context, r *rules.Rule, unit string, ru rules.Unit, lists model.Value) ([]Scored, []schema.NotAssessed, error) {
	if r == nil {
		return nil, nil, errors.New("engine: missing rule")
	}
	ru.Unparsed = mcpCommandsUnparsed(r, ru.Unparsed)
	if planOnly(r) {
		return scorePlan(ctx, r, unit, ru, lists)
	}

	ev := rules.EvaluateContext(ctx, r, ru)

	var notAssessed []schema.NotAssessed
	for _, na := range ev.NotAssessed {
		reason, detail := notAssessedReason(na.Reason)
		notAssessed = append(notAssessed, schema.NotAssessed{RuleID: r.ID, Unit: unit, Path: na.Path, Reason: reason, Detail: detail})
	}

	if len(ev.Hits) == 0 {
		return nil, notAssessed, nil
	}

	// The requires block holds, or there would be no hit. The hits of
	// rules.EvaluateContext carry no node index, which grouping needs, so an
	// aggregate runs on the compiled plan.
	if r.Report.AggregateOrDefault() != rules.DefaultAggregate {
		return scorePlan(ctx, r, unit, ru, lists)
	}

	raws := make([]Raw, 0, len(ev.Hits))
	for _, h := range ev.Hits {
		raws = append(raws, Raw{Hit: h, Branch: h.Branch, Origin: originOf(h.Node), Scan: ru.Scan, Commands: ru.Nodes})
	}

	// built[i] is paired with ev.Hits[i] below: Build returns one finding per
	// hit in input order (TestBuildKeepsOneFindingPerHitInInputOrder). Any
	// other count leaves the rule not assessed instead of pairing a finding
	// with the wrong hit (fail closed).
	built, err := Build(r, raws)
	if err != nil || len(built) != len(ev.Hits) {
		return nil, append(notAssessed, schema.NotAssessed{RuleID: r.ID, Unit: unit, Reason: "rule_skipped", Detail: detailBuild}), nil
	}

	out := make([]Scored, 0, len(built))

	for i, f := range built {
		group := GroupOf(ev.Hits[i].Node)
		if MissingJobGroup(ev.Hits[i].Node) {
			notAssessed = append(notAssessed, schema.NotAssessed{RuleID: r.ID, Unit: unit, Path: ev.Hits[i].Node.File, Reason: "input_unparsed"})
		}

		confidence := ""
		if d := ev.Hits[i].Detector; d != nil {
			confidence = d.Confidence
		}
		fallback, _ := nodeValue(ev.Hits[i].Node, "parse_fallback").Bool()

		scored, err := Score(Input{Finding: f, Rule: r, DetectorConfidence: confidence, Fallback: fallback, Group: group, When: func(c *rules.Condition) rules.Tri {
			return (rules.PlanHit{Hit: ev.Hits[i]}).When(c, ru, rules.Env{Scan: ru.Scan, Config: lists})
		}})
		if err != nil {
			return nil, nil, err
		}

		// A selector hit whose severity no step changed keeps the evidence
		// fields of its rule only; a detector hit records the empty list.
		if mods, ok := scored.Finding.Evidence[evidenceModifiers].([]Modifier); ok && len(mods) == 0 && ev.Hits[i].Detector == nil {
			delete(scored.Finding.Evidence, evidenceModifiers)
		}

		out = append(out, scored)
	}

	return out, notAssessed, nil
}

// planOnly reports a rule that rules.EvaluateContext leaves not assessed
// and that therefore runs on its compiled plan, as in the rule-test harness:
// a branch rule with severity cases, modifiers, combined_with or branch lets,
// and a selector rule with let bindings or a condition in its where that only
// a plan evaluates (needsPlan; scan-engine §4.3). A rule with a requires block
// stays with rules.EvaluateContext, which checks it.
func planOnly(r *rules.Rule) bool {
	if r.Requires != nil || r.Match.Detector != "" {
		return false
	}

	if s := r.Match.Selector; s != nil && len(r.Match.Branches) == 0 {
		return len(s.Let) > 0 || (s.Where != nil && needsPlan(s.Where))
	}

	if len(r.Match.Branches) == 0 || r.Match.Selector != nil {
		return false
	}

	if len(r.Severity.Cases) > 0 || len(r.Severity.Modifiers) > 0 || len(r.Severity.CombinedWith) > 0 {
		return true
	}

	return slices.ContainsFunc(r.Match.Branches, func(b rules.Branch) bool { return len(b.Let) > 0 })
}

// needsPlan reports whether c or a condition nested in it is one that
// rules.EvaluateContext does not evaluate in a selector rule: a unit_has or
// unit_lacks join, or a predicate with a transform, every, or a config, scan
// or evidence source. A reference to a let needs a let, which planOnly checks.
func needsPlan(c *rules.Condition) bool {
	if c.UnitHas != nil || c.UnitLacks != nil {
		return true
	}

	if c.Transform != "" || (c.Every != nil && *c.Every) || c.Config != "" || c.Scan != "" || c.Evidence != nil {
		return true
	}

	for _, list := range [][]rules.Condition{c.AllOf, c.AnyOf, c.NoneOf} {
		for i := range list {
			if needsPlan(&list[i]) {
				return true
			}
		}
	}

	return false
}

// builtinPlan is the plan of a built-in rule file and the JSON encoding of
// its rule. Neither is changed after it is stored.
type builtinPlan struct {
	plan    *rules.Plan
	encoded []byte
}

// builtinPlans holds the builtinPlan of each built-in rule by id, stored when
// a unit first needs it: a scan evaluates every rule once per unit.
var builtinPlans sync.Map //nolint:gochecknoglobals // cache of plans compiled from the embedded, immutable rule files

// compileBuiltin returns the plan of the built-in rule file with the given
// source, compiled at most once per id but for concurrent first calls, which
// all return the same plan.
func compileBuiltin(id string, source []byte) (builtinPlan, error) {
	if v, ok := builtinPlans.Load(id); ok {
		return v.(builtinPlan), nil //nolint:forcetypeassert // the map holds nothing else
	}

	p, err := rules.Compile(source)
	if err != nil {
		return builtinPlan{}, fmt.Errorf("engine: compile built-in rule: %w", err)
	}

	encoded, err := json.Marshal(p.Rule)
	if err != nil {
		return builtinPlan{}, fmt.Errorf("engine: encode built-in rule: %w", err)
	}

	v, _ := builtinPlans.LoadOrStore(id, builtinPlan{plan: p, encoded: encoded})

	return v.(builtinPlan), nil //nolint:forcetypeassert // the map holds nothing else
}

// compileRule compiles a rule to its plan. A built-in rule is compiled from
// its source, which keeps the source order of its let bindings, and its plan
// is shared. A rule that has no embedded source, or differs from it, is
// compiled from the struct: its lets are bound in name order, and a reference
// to a later one is an error (rules.ErrLetRef).
func compileRule(r *rules.Rule) (*rules.Plan, error) {
	data, err := json.Marshal(r)
	if err != nil {
		return nil, fmt.Errorf("engine: encode rule: %w", err)
	}

	if source, err := builtin.Files.ReadFile(r.ID + ".yaml"); err == nil {
		b, err := compileBuiltin(r.ID, source)
		if err != nil {
			return nil, err
		}

		if bytes.Equal(b.encoded, data) {
			return b.plan, nil
		}
	}

	p, err := rules.Compile(data)
	if err != nil {
		return nil, fmt.Errorf("engine: compile rule: %w", err)
	}

	return p, nil
}

// scorePlan is scoreRule for a planOnly rule and for a rule with an
// aggregate: evaluation, aggregation, evidence and scoring as the rule-test
// harness does them. It does not check the requires block.
func scorePlan(ctx context.Context, r *rules.Rule, unit string, ru rules.Unit, lists model.Value) ([]Scored, []schema.NotAssessed, error) {
	p, err := compileRule(r)
	if err != nil {
		return nil, nil, err
	}

	env := rules.Env{Scan: ru.Scan, Config: lists}
	ev := p.EvaluateContext(ctx, ru, env)

	var na []schema.NotAssessed
	for _, n := range ev.NotAssessed {
		reason, detail := notAssessedReason(n.Reason)
		na = append(na, schema.NotAssessed{RuleID: r.ID, Unit: unit, Path: n.Path, Reason: reason, Detail: detail})
	}

	return scoreGroups(p, r, unit, ru, env, ev.Hits, na)
}

// notAssessedReason maps a rule's not_assessed reason onto the closed list of
// scan-engine §4.5 item 1 and returns the original model reason as the
// detail when it was mapped. An unmapped reason becomes detector_error, never
// a pass-through, so the JSON output keeps to the scan-v1 enum.
func notAssessedReason(reason string) (string, string) {
	switch reason {
	case "input_unparsed", "git_state_unknown", "requires_flag", "requires_permission", "scope_not_scanned",
		"unsupported_in_mode", "tree_truncated", "detector_error", "rule_limit_exceeded",
		"introspection_unavailable", "rule_skipped":
		return reason, ""
	case "default_workflow_permissions_unknown":
		// The default comes only from gha.default_workflow_permissions or
		// --github-settings (scan-engine §7 item 3).
		return "requires_flag", reason
	case "git_index_unavailable", "not_in_repository":
		return "git_state_unknown", reason
	case "permissions_unparsed", "local_action_unread", "triggers_unparsed", "ci_image_unparsed",
		"ci_task_version_unparsed", "non_integer_number":
		return "input_unparsed", reason
	case "composite_depth", "expansion_limit", "input_too_deep", "value_truncated":
		// A local action nested in a composite, or one beyond the step cap of
		// a workflow, is not expanded; a value over a size or depth limit is
		// not kept whole.
		return "rule_limit_exceeded", reason
	case "runner_unknown", "script_path_unresolved", "symlink_unknown", "not_detected", "codeowners_unavailable",
		"ci_agent_steps_not_assessed", "ci_agent_steps_not_modelled", "ci_external_unresolved", "ci_matrix_value",
		"ci_no_pipeline_in_file", "ci_pin_unknown", "ci_reference_tag_unresolved", "ci_run_steps_not_modelled",
		"ci_secrets_not_in_file", "ci_settings_not_in_file", "ci_token_scope_not_in_file", "ci_trigger_not_derived",
		"ci_trigger_trust_unknown", "ci_value_set_at_start":
		// The input parsed, but the files give no static answer: a custom
		// runner label, an expression, a setting kept by the CI service or a
		// reference that is not followed.
		return "rule_skipped", reason
	default:
		return "detector_error", reason
	}
}

// modelDiagnostic returns the error-class diagnostic of a not_assessed detail
// that names missing workflow input, or "" for every other detail.
func modelDiagnostic(detail string) (parse.Code, string) {
	switch detail {
	case "local_action_unread":
		return parse.CodeParseError, "local action definition could not be parsed"
	case "triggers_unparsed":
		return parse.CodeParseError, "workflow triggers could not be parsed"
	case "composite_depth", "expansion_limit":
		return parse.CodeModelLimitExceeded, "local action is nested too deep or has too many steps to expand"
	default:
		return "", ""
	}
}

// scoreGroups aggregates, builds and scores the plan hits of rule r in one
// unit; na are the not_assessed records of the evaluation.
func scoreGroups(p *rules.Plan, r *rules.Rule, unit string, ru rules.Unit, env rules.Env, hits []rules.PlanHit, na []schema.NotAssessed) ([]Scored, []schema.NotAssessed, error) {
	groups := p.Aggregate(hits, env)
	if len(groups) == 0 {
		return nil, na, nil
	}

	raws := make([]Raw, 0, len(groups))
	for _, g := range groups {
		h := g.Hits[0]
		raws = append(raws, Raw{Hit: h.Hit, Branch: h.Branch, Origin: originOf(h.Node), Lets: h.Lets, Scan: ru.Scan, Commands: ru.Nodes, Others: OtherHits(r, g)})
	}

	// The groups are made; Build builds one finding per group. Only a unit
	// aggregate changes the finding itself (path '.', anchor unit:,
	// related_locations); the other aggregates are built from the first hit.
	buildRule := *r
	if buildRule.Report.Aggregate != "unit" {
		buildRule.Report.Aggregate = ""
	}

	built, err := Build(&buildRule, raws)
	if err != nil || len(built) != len(groups) {
		return nil, append(na, schema.NotAssessed{RuleID: r.ID, Unit: unit, Reason: "rule_skipped", Detail: detailBuild}), nil
	}

	out := make([]Scored, 0, len(built))
	for i, f := range built {
		h := groups[i].Hits[0]
		if MissingJobGroup(h.Node) {
			na = append(na, schema.NotAssessed{RuleID: r.ID, Unit: unit, Path: h.Node.File, Reason: "input_unparsed"})
		}

		var evidence map[string]model.Value
		confidence := ""
		if h.Detector != nil {
			evidence, confidence = h.Detector.Evidence, h.Detector.Confidence
		}

		f.Evidence = GroupEvidence(p, groups[i], evidence)
		fallback, _ := nodeValue(h.Node, "parse_fallback").Bool()

		s, err := Score(Input{Finding: f, Rule: r, DetectorConfidence: confidence, Fallback: fallback, Group: GroupOf(h.Node), When: func(c *rules.Condition) rules.Tri {
			return h.When(c, ru, env)
		}})
		if err != nil {
			return nil, na, err
		}

		out = append(out, s)
	}

	return out, na, nil
}

// OtherHits are the hits of group g after the first for a rule with
// aggregate: unit (Raw.Others), used by the pipeline and the rule-test
// harness alike; nil for every other rule.
func OtherHits(r *rules.Rule, g rules.Group) []rules.Hit {
	if r.Report.Aggregate != "unit" || len(g.Hits) < 2 {
		return nil
	}

	out := make([]rules.Hit, 0, len(g.Hits)-1)
	for _, h := range g.Hits[1:] {
		out = append(out, h.Hit)
	}

	return out
}

// GroupEvidence is rules.Plan.Fields of group g, used by the pipeline and the
// rule-test harness alike. For a rule with aggregate: unit it drops a hit whose
// evidence repeats that of an earlier hit in the same file, such as the second
// agent job of one workflow, from every list; hits that differ in any field
// keep their rows, so the lists stay aligned.
func GroupEvidence(p *rules.Plan, g rules.Group, detector map[string]model.Value) map[string]any {
	fields := p.Fields(g, detector)
	if p.Rule.Report.Aggregate != "unit" || len(g.Hits) < 2 {
		return fields
	}

	lists := map[string][]any{}
	for name, v := range fields {
		// A detector field holds one value for the group, not one per hit.
		if l, ok := v.([]any); ok && len(l) == len(g.Hits) && p.Rule.Report.Evidence[name].From != "detector" {
			lists[name] = l
		}
	}

	seen := map[string]bool{}
	var keep []int
	for i, h := range g.Hits {
		row := make(map[string]any, len(lists))
		for name, l := range lists {
			row[name] = l[i]
		}
		key, err := json.Marshal([]any{h.Node.File, row}) // map keys are sorted
		if err != nil {
			return fields
		}
		if !seen[string(key)] {
			seen[string(key)] = true
			keep = append(keep, i)
		}
	}

	for name, l := range lists {
		rows := make([]any, 0, len(keep))
		for _, i := range keep {
			rows = append(rows, l[i])
		}
		fields[name] = rows
	}

	return fields
}

// OriginOf is the origin of a node, used by the pipeline and the rule-test
// harness alike. A command node is at its command's source position; a
// followed script, script, profile or alias line is anchored by its
// normalised line (KeyLine), an alias by its whole profile line. Other
// nodes are at the pointer of the entry in their file, read from the node's
// key field (/mcpServers/<name>).
func OriginOf(n model.Node) Origin { return originOf(n) }

// SchemaClient is the result schema's client id of a discovery client id
// (schemaClient), used by the pipeline and the rule-test harness alike.
func SchemaClient(id string) string { return schemaClient(id) }

// MissingJobGroup reports unavailable workflow/job identity on a job, step,
// or workflow command. Such findings cannot be assessed for job combinations.
func MissingJobGroup(n model.Node) bool {
	source, _ := nodeValue(n, "source_kind").Str()
	if n.Kind != parse.KindJob && n.Kind != parse.KindStep &&
		(n.Kind != parse.KindCommand || source != "gha_run") {
		return false
	}
	g := GroupOf(n)
	return g.Workflow == "" || g.Job == ""
}

func originOf(n model.Node) Origin {
	var o Origin

	// A workflow step is at /jobs/<job>/steps/<index> when both are known.
	if n.Kind == parse.KindStep {
		g := GroupOf(n)
		if g.Job != "" && g.Step != "" {
			o.Base = []Segment{{Name: "jobs"}, {Name: g.Job}, {Name: "steps"}, {Name: g.Step}}
		}

		return o
	}

	if n.Kind == "command" {
		command, _ := n.Root().Get("command_line")
		o.Loc = command.Loc()

		kind, _ := n.Root().Get("source_kind")
		switch s, _ := kind.Str(); s {
		case "followed_script", "script_line", "profile_line", "alias":
			// The anchor is the source line with its secrets replaced;
			// command_line is redacted as a whole, and only the body of an
			// alias (scan-engine §5.5).
			line, _ := n.Root().Get("source_line")
			o.KeyFormat = KeyLine
			o.Line, _ = line.Str()

			return o
		}
	}

	key, st := n.Root().Get("key")
	if st != model.StatusFound {
		return o
	}

	s, ok := key.Str()
	if !ok || !strings.HasPrefix(s, "/") {
		return o
	}

	for _, tok := range strings.Split(s[1:], "/") {
		o.Base = append(o.Base, Segment{Name: strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")})
	}

	return o
}

// schemaFinding converts a finding to the record of secruna.scan/v1.
func schemaFinding(f Finding) (schema.Finding, error) {
	ev, err := json.Marshal(f.Evidence)
	if err != nil {
		return schema.Finding{}, fmt.Errorf("engine: encode evidence of %s: %w", f.RuleID, err)
	}

	related := make([]schema.RelatedLocation, len(f.RelatedLocations))
	for i, loc := range f.RelatedLocations {
		related[i] = schema.RelatedLocation{Location: schema.Location(loc)}
	}
	return schema.Finding{
		RelatedLocations: related,
		ID:               f.ID, RuleID: f.RuleID, RuleVersion: f.RuleVersion, Severity: f.Severity, Confidence: f.Confidence,
		Title: f.Title, Message: f.Message, Target: f.Target, ASI: f.ASI, Unit: f.Unit, Client: schemaClient(f.Client),
		Location: schema.Location(f.Location), Scope: f.Scope, GitTracked: f.GitTracked, Evidence: ev,
		Remediation: f.Remediation, References: f.References, Fingerprint: f.Fingerprint,
	}, nil
}

// schemaClient is the result schema's client id ($defs/client of
// secruna.scan/v1) for a discovery client id. Only the two discovery ids
// outside that enum are renamed, as the inventory does: Gemini CLI's
// "gemini" and the "cross-tool" rows (scripts, shell profiles), which belong
// to no client. Any other id passes through unchanged, so report validation
// still rejects an unknown or misspelled one. The rule-test harness uses it
// too (SchemaClient).
func schemaClient(id string) string {
	switch id {
	case "gemini":
		return "gemini-cli"
	case "cross-tool":
		return "generic"
	}

	return id
}

func schemaDiagnostic(d parse.Diagnostic) schema.Diagnostic {
	return schema.Diagnostic{
		Code: string(d.Code), Class: string(d.Class), Unit: d.Unit, Path: d.Path,
		Line: d.Line, Column: d.Column, Key: d.Key, RuleID: d.RuleID, Message: d.Message,
	}
}

// applyVersions fills client.version before rules consume the model. The
// first version of a client in the order of versions.Programs counts: for
// cursor the editor's, and that of cursor-agent only without it.
func applyVersions(nodes []model.Node, detected []versions.Version) {
	for i := range nodes {
		n := &nodes[i]
		if n.Kind != parse.KindClient {
			continue
		}
		for _, v := range detected {
			if v.Client != n.Client {
				continue
			}
			for j := range n.Fields {
				if n.Fields[j].Key == "version" {
					n.Fields[j].Value = model.NewString(v.Version, "version", model.Loc{})
				}
			}
			break
		}
	}
}
