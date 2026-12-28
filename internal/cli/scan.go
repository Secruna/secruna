// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/internal/scan/baseline"
	"github.com/secruna/secruna/internal/scan/config"
	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/feed"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/schema"
)

const scanLong = `Scans the agent and MCP configuration of each PATH (default: the current
directory).

Exit codes: 0 no finding at or above --fail-on, 1 at least one such finding
(with --compare and --fail-on-new: at least one such new finding),
2 usage, configuration or (with --strict) parse error or incomplete run,
3 internal error, output write failure (the output files are then left as
they were before the run) or, with --upload-required, a failed upload.
When several apply, the highest code wins.`

// rulesVersion is the value of tool.rules_version that this slice has no
// source for yet: the rule set has no release version yet.
const rulesVersion = "2026.11"

// maxDepthLimit is the largest --max-depth (scan-engine §2.6).
const maxDepthLimit = 10

// unitLabelRE is the form of --unit-label: the user unit id is user:<label>.
var unitLabelRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// sarifCategoryPattern is the form of --sarif-category, the
// automationDetails.id prefix: segments of letters, digits, dot, underscore
// and hyphen joined by "/", with no empty segment and no trailing "/" (the
// renderer adds "/<unit id>/"). Its length is checked against
// maxSARIFCategory. It is a constant compiled on use, not a package-level
// regexp, because this package is on the hook binary's graph and adds no
// init work there (guard-runtime §2.1 rule 3, TestInitOrder).
const sarifCategoryPattern = `^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*$`

// validSARIFCategory reports whether s has the form of sarifCategoryPattern.
// A pattern that does not compile rejects every value (fail closed).
func validSARIFCategory(s string) bool {
	ok, err := regexp.MatchString(sarifCategoryPattern, s)
	return err == nil && ok
}

// maxSARIFCategory is the longest --sarif-category.
const maxSARIFCategory = 100

// maxConfigChanged is the most --config-changed paths: .secruna/scan.yaml,
// the baseline and the 200 custom rule files of scan-engine §4.13.
const maxConfigChanged = 202

// maxConfigChangedPath is the longest --config-changed path in bytes.
const maxConfigChangedPath = 1024

// repoRelative reports whether p is a clean, repository-relative path in
// slash form: not empty, not the root itself, not absolute, no .. segment,
// no control, format (bidi, zero-width, tag) or line or paragraph separator
// character.
func repoRelative(p string) bool {
	return p != "" && p != "." && len(p) <= maxConfigChangedPath && utf8.ValidString(p) && path.Clean(p) == p &&
		!strings.HasPrefix(p, "/") && !strings.ContainsAny(p, "\\:") && p != ".." && !strings.HasPrefix(p, "../") &&
		!strings.ContainsFunc(p, func(r rune) bool { return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) })
}

// scanFlags are the flags of secruna scan (ux §2.2, scan-engine §4.12,
// §5.7, §5.8) after checkScanFlags.
type scanFlags struct {
	paths                        []string
	scope                        string
	maxDepth                     int
	outputArgs                   []string
	outputs                      []outputSpec
	failOn, minSeverity          string
	rules, skipRules             []string
	baseline, writeBaseline      string
	compare                      string // --compare FILE: the previous result (scan-engine §7.3)
	compareSet, failOnNew        bool
	report                       string
	strict, deterministic        bool
	staged                       bool
	experimental, ignoreRepoConf bool
	config, unitLabel, today     string
	format                       string
	noColor, quiet, verbose      bool
	detectVersions               bool
	configChanged                []string
	prBaseDir                    string
	prBase                       *config.PRBase
	sarif                        sarifFlags
	upload                       uploadFlags
	// command: the run is the secruna scan command. Only that command uploads; the scans of secruna mcp serve
	// never do (ADR 0033 item 2).
	command bool
}

// sarifFlags are the --sarif-* flags (scan-engine §6.1).
type sarifFlags struct {
	split, category            string
	includeUser                bool
	set, splitSet, categorySet bool // a --sarif-* flag was given; --sarif-split, --sarif-category was given
}

// newScan builds the scan command. Flags and PATH arguments may be mixed;
// a PATH that starts with "-" follows "--". The scan runs under ctx, the
// context Run was given (the same one cobra executes with).
func newScan(ctx context.Context, stdout, stderr io.Writer, b Build, code *int) *cobra.Command {
	var sf scanFlags

	cmd := &cobra.Command{
		Use:   "scan [PATH...]",
		Short: "Scan agent and MCP configuration and report risky settings",
		Long:  scanLong,
		RunE: func(cmd *cobra.Command, args []string) error {
			fl := cmd.Flags()
			sf.sarif.splitSet = fl.Changed("sarif-split")
			sf.sarif.categorySet = fl.Changed("sarif-category")
			sf.sarif.set = sf.sarif.splitSet || sf.sarif.categorySet || fl.Changed("sarif-include-user")
			sf.paths = args
			sf.command = true
			sf.compareSet = fl.Changed("compare")
			if fl.Changed("pr-base-dir") {
				if sf.prBaseDir == "" {
					return usage("--pr-base-dir requires a directory")
				}
				if fl.Changed("config") || fl.Changed("baseline") {
					return usage("--pr-base-dir excludes --config and --baseline")
				}
				if sf.scope == "user" {
					return usage("--pr-base-dir requires repository content")
				}
				if sf.detectVersions {
					return usage("--pr-base-dir excludes --detect-versions")
				}
			}

			if err := checkScanFlags(&sf); err != nil {
				return err
			}

			if err := checkUpload(sf.upload, secrunaHome()); err != nil {
				return err
			}

			if sf.upload.workload.identity != "" {
				if err := workloadConfig(ctx, sf.upload.workload, b).Validate(); err != nil {
					return usage(err.Error())
				}
			}
			*code = runScan(ctx, &sf, stdout, stderr, b)

			return nil
		},
	}

	f := cmd.Flags()
	f.StringVar(&sf.scope, "scope", "repo", "repo (repository content), user (this user's and machine's agent configuration) or all")
	f.IntVar(&sf.maxDepth, "max-depth", 3, "how deep to look for git work trees under a PATH that is not in one (0 to 10; 0: no search)")
	f.StringArrayVar(&sf.outputArgs, "output", nil,
		"repeatable FMT[=FILE]: table, md, json, sarif, codequality, junit or html; without =FILE to stdout (at most one); default table on a terminal, md otherwise")
	f.StringVar(&sf.failOn, "fail-on", "high", "exit 1 when a finding is at or above this level: critical, high, medium, low or none")
	f.StringVar(&sf.minSeverity, "min-severity", "", "hide findings below this level: critical, high, medium, low or info (default low)")
	f.StringArrayVar(&sf.rules, "rule", nil, "repeatable; run only rules matching this id or glob (SCN-6*)")
	f.StringArrayVar(&sf.skipRules, "skip-rule", nil, "repeatable; do not run rules matching this id or glob")
	f.StringVar(&sf.prBaseDir, "pr-base-dir", "", "directory containing .secruna-pr-base and base copies of scan configuration")
	f.StringVar(&sf.baseline, "baseline", "", "report only findings that are not in this baseline FILE")
	f.StringVar(&sf.writeBaseline, "write-baseline", "", "record the current findings as a baseline in FILE")
	f.StringVar(&sf.compare, "compare", "", "compare with the previous secruna.scan/v1 result in FILE: new, fixed, changed and unchanged findings")
	f.BoolVar(&sf.failOnNew, "fail-on-new", false, "with --compare: only new findings count for --fail-on")
	f.StringVar(&sf.report, "report", "", "assessment: add the organisation and per-unit roll-up")
	f.BoolVar(&sf.strict, "strict", false, "exit 2 on any error-class diagnostic or an incomplete run")
	f.BoolVar(&sf.staged, "staged", false, "scan indexed repository content; omit user scope")
	f.BoolVar(&sf.deterministic, "deterministic", false, "omit timestamps and host-specific paths")
	f.StringVar(&sf.config, "config", "", "scan configuration FILE; replaces <repo>/.secruna/scan.yaml")
	f.BoolVar(&sf.ignoreRepoConf, "ignore-repo-config", false, "ignore <repo>/.secruna/scan.yaml")
	f.BoolVar(&sf.experimental, "experimental", false, "also run rules with status experimental")
	f.StringVar(&sf.unitLabel, "unit-label", "", "with --scope user or all: name the user unit user:LABEL")
	f.StringVar(&sf.today, "today", "", "fix the run date YYYY-MM-DD (suppression expiry, feed staleness)")
	f.StringVar(&sf.format, "format", "", "stdout format: table, md or json")
	f.BoolVar(&sf.noColor, "no-color", false, "no colour in the table")
	f.BoolVar(&sf.quiet, "quiet", false, "no warnings on stderr")
	f.BoolVar(&sf.verbose, "verbose", false, "show info findings in the table when --min-severity is not given")
	f.BoolVar(&sf.detectVersions, "detect-versions", false,
		"run claude, cursor, cursor-agent, codex, copilot and code with --version to record client versions (2 s each)")
	f.StringArrayVar(&sf.configChanged, "config-changed", nil,
		"repeatable; report SCN-710 for this repository-relative scan configuration PATH that a pull request changed (set by the GitHub Action)")
	f.StringVar(&sf.sarif.split, "sarif-split", "", "with --output sarif: write one file per unit into the directory DIR")
	f.BoolVar(&sf.sarif.includeUser, "sarif-include-user", false, "with --output sarif: add user-scope findings in a separate run")
	f.StringVar(&sf.sarif.category, "sarif-category", "", "with --output sarif: the automationDetails.id prefix (default secruna-scan)")
	addUploadFlags(cmd, &sf.upload)

	return cmd
}

func usage(text string) error { return fmt.Errorf("%w: %s", errUsage, text) }

// checkScanFlags checks the flag values and parses --output. Error texts
// name the problem, never the argument.
func checkScanFlags(sf *scanFlags) error {
	levels := []string{"critical", "high", "medium", "low"}

	switch {
	case !slices.Contains([]string{"repo", "user", "all"}, sf.scope):
		return usage("--scope takes repo, user or all")
	case sf.maxDepth < 0 || sf.maxDepth > maxDepthLimit:
		return usage("--max-depth takes 0 to 10")
	case !slices.Contains(append(levels, "none"), sf.failOn):
		return usage("--fail-on takes critical, high, medium, low or none")
	case sf.minSeverity != "" && !slices.Contains(append(levels, "info"), sf.minSeverity):
		return usage("--min-severity takes critical, high, medium, low or info")
	case sf.report != "" && sf.report != "assessment":
		return usage("--report takes assessment")
	case sf.format != "" && !slices.Contains([]string{"table", "md", "json"}, sf.format):
		return usage("--format takes table, md or json")
	case sf.quiet && sf.verbose:
		return usage("--quiet and --verbose exclude each other")
	case sf.staged && sf.scope != "repo":
		// §2.8: user scope is not scanned; refuse rather than narrow.
		return usage("--staged scans repository content only; it takes no --scope user or all")
	case sf.unitLabel != "" && sf.scope == "repo":
		return usage("--unit-label needs --scope user or all")
	case sf.unitLabel != "" && !unitLabelRE.MatchString(sf.unitLabel):
		return usage("--unit-label takes letters, digits, dot, underscore and hyphen")
	case len(sf.configChanged) > 0 && sf.scope == "user":
		return usage("--config-changed needs a repository unit; it takes no --scope user")
	case len(sf.configChanged) > maxConfigChanged:
		return usage("--config-changed takes at most 202 paths")
	case slices.ContainsFunc(sf.configChanged, func(p string) bool { return !repoRelative(p) }):
		return usage("--config-changed takes a clean repository-relative path without .. segments")
	case sf.compareSet && sf.compare == "":
		return usage("--compare takes a FILE")
	case sf.failOnNew && !sf.compareSet:
		return usage("--fail-on-new needs --compare")
	}

	if sf.today != "" {
		if _, err := engine.ParseDate(sf.today); err != nil {
			return usage("--today takes a date YYYY-MM-DD")
		}
	}

	if err := parseOutputs(sf); err != nil {
		return err
	}

	if err := checkOutputFiles(sf); err != nil {
		return err
	}

	return checkSARIFFlags(sf)
}

// checkSARIFFlags checks the --sarif-* flags against the outputs.
func checkSARIFFlags(sf *scanFlags) error {
	var sarifs []outputSpec

	for _, o := range sf.outputs {
		if o.format == "sarif" {
			sarifs = append(sarifs, o)
		}
	}

	switch {
	case sf.sarif.set && len(sarifs) == 0:
		return usage("--sarif-split, --sarif-include-user and --sarif-category need --output sarif")
	case sf.sarif.splitSet && sf.sarif.split == "":
		return usage("--sarif-split takes a directory")
	case sf.sarif.splitSet && (len(sarifs) != 1 || sarifs[0].file != ""):
		return usage("--sarif-split writes into its directory, not to sarif=FILE")
	case sf.sarif.categorySet && (len(sf.sarif.category) > maxSARIFCategory || !validSARIFCategory(sf.sarif.category)):
		return usage("--sarif-category takes at most 100 letters, digits, dot, underscore and hyphen, in segments joined by /")
	}

	return nil
}

// scanned is the merged outcome of the engine over every unit.
type scanned struct {
	junitRules    map[string][]report.RuleInfo
	junitFindings []schema.Finding
	res           engine.Result
	minSev        map[string]string    // effective --min-severity by unit id
	baseline      *baseline.Summary    // nil without --baseline
	comparison    *baseline.Comparison // nil without --compare
	suppressed    []schema.Suppressed  // findings hidden by a suppression (scan-engine §7.1)
	current       []schema.Finding     // findings before baseline and --min-severity, for --write-baseline
	hidden        int
	host          scanHost
	table         *scanned      // what the table shows instead under --verbose; nil: the same findings
	feed          feed.Snapshot // the known-bad feed in use (scan-engine §8.8)
}

// builtinRules parses the built-in rules once per process: secruna mcp serve
// and the tests scan many times, and parsing is most of the time of a small
// scan. A scan reads the rules and never changes them.
var builtinRules = sync.OnceValues(func() ([]*rules.Rule, error) { //nolint:gochecknoglobals // immutable, parsed once
	return new(rules.Catalogue).Rules()
})

func runScan(ctx context.Context, sf *scanFlags, stdout, stderr io.Writer, b Build) int {
	if sf.prBaseDir != "" {
		base, err := config.LoadPRBase(ctx, sf.prBaseDir)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "secruna scan: %s\n", err)
			return ExitUsage
		}
		sf.prBase = base
		sf.ignoreRepoConf = true
	}
	prev, code := readPrevious(sf, stderr)
	if code != ExitOK {
		return code
	}

	start, err := engine.StartRun(inputsForFeed(ctx).clock, sf.today)
	if err != nil {
		return internalError(stderr, "the run date cannot be read")
	}

	all, err := builtinRules()
	if err != nil {
		return internalError(stderr, "the built-in rules do not load")
	}

	snap, feedDiags, err := loadFeed(ctx, start.Today)
	if err != nil {
		return internalError(stderr, feedFailure(err))
	}

	sc, code := scanUnits(ctx, sf, all, rulesFeed(snap), start.Today, stderr)
	if code != ExitOK {
		return code
	}

	sc.feed = snap
	sc.res.Diagnostics = append(sc.res.Diagnostics, feedDiags...)

	for _, d := range feedDiags {
		warn(sf, stderr, d.Code+": "+d.Message)
	}

	if code := applyBaseline(sf, &sc, stderr); code != ExitOK {
		return code
	}

	// --min-severity only filters output: hidden findings still count for
	// --fail-on. Baseline exclusions have already been applied above.
	exit := scanExit(sc.res.Findings, sc.res.Diagnostics, sc.res.Complete, sf.strict, sf.failOn)
	if prev != nil && sf.failOnNew {
		exit = failOnNew(sc.res.Findings, compareWith(sf, &sc, *prev), sc.res.Diagnostics, sc.res.Complete, sf.strict, sf.failOn)
	}

	sc.junitFindings = slices.Clone(sc.res.Findings)

	// --verbose implies --min-severity info for the table only (§4.12).
	if sf.verbose && sf.minSeverity == "" {
		table := sc
		compareReported(sf, &table, prev)
		sc.table = &table
	}

	sc.res.Findings = hideBelowMin(sc.res.Findings, sc.minSev, &sc.hidden)
	compareReported(sf, &sc, prev)

	if prev != nil {
		for _, text := range baseline.Mismatches(*prev, coverageOf(sf, &sc)) {
			warn(sf, stderr, text)
		}
	}

	if !sc.res.Complete {
		warn(sf, stderr, "the run is incomplete: "+sc.res.IncompleteReason)
	}

	code, written := writeOutputs(ctx, sf, &sc, start, exit, len(all), stdout, stderr, b)
	if !written || !sf.command {
		return code // an output failed (the upload comes only after every output is written), or secruna mcp serve
	}

	// On an enrolled device every scan uploads unless turned off (ADR 0033 item 2); otherwise nothing is sent.
	home := secrunaHome()

	plan := planUpload(ctx, sf.upload, sf.staged, home)
	if !plan.due() {
		return finishUpload(ctx, uploadRun{Plan: plan}, schema.Result{}, code, stderr)
	}

	res, err := assemble(sf, &sc, start, exit, len(all), b)
	if err != nil {
		return internalError(stderr, "the result is invalid")
	}

	if sf.upload.workload.identity != "" {
		return finishWorkloadUpload(ctx, sf.upload.workload, sf.upload.required, b, all, res, code, stderr)
	}
	return finishUpload(ctx, newUploadRun(ctx, plan, sf.upload.required, home, b, all), res, code, stderr)
}

// rulesFeed is the selected feed as the feed_match and client_version_advisory
// detectors read it. The development fallback is not a feed: it gives nil, so
// that the rules that need a feed are not assessed. Only its staleness is never
// evaluated.
func rulesFeed(snap feed.Snapshot) *rules.Feed {
	if !snap.StaleEvaluated() {
		return nil
	}
	out := &rules.Feed{Version: snap.Version(), PublishedAt: snap.PublishedAt()}
	for _, e := range snap.Entries() {
		re := rules.FeedEntry{ID: e.ID, Kind: e.Kind, Status: e.Status, SourceURLs: e.SourceURLs}
		for _, m := range e.Match {
			c := rules.FeedCondition{
				Type: m.Type, Ecosystem: m.Ecosystem, Name: m.Name, Versions: m.Versions, LaunchID: m.LaunchID,
				Digest: m.Digest, Host: m.Host, PathPrefix: m.PathPrefix,
			}
			for _, r := range m.Affected {
				c.Affected = append(c.Affected, rules.FeedRange{Introduced: r.Introduced, Fixed: r.Fixed, LastAffected: r.LastAffected})
			}
			re.Match = append(re.Match, c)
		}
		out.Entries = append(out.Entries, re)
	}
	for _, a := range snap.ClientAdvisories() {
		out.ClientAdvisories = append(out.ClientAdvisories, rules.ClientAdvisory{
			Client: a.Client, AdvisoryID: a.AdvisoryID, FixedIn: a.FixedIn, IntroducedIn: a.IntroducedIn,
			Severity: a.Severity, SourceURL: a.SourceURL,
		})
	}
	return out
}

// scanUnits resolves the PATH arguments to units, loads each unit's scan
// configuration and rule selection, and runs the engine once per unit.
func scanUnits(ctx context.Context, sf *scanFlags, all []*rules.Rule, fd *rules.Feed, today string, stderr io.Writer) (scanned, int) {
	home, err := os.UserHomeDir()
	if err != nil {
		home = ""
	}

	sc := scanned{res: engine.Result{Complete: true}, minSev: map[string]string{}, junitRules: map[string][]report.RuleInfo{}, host: scanHost{home: home}}

	if sf.scope != "repo" {
		r, err := paths.FromProcess()
		if err != nil {
			// The step that engine.Scan names for the same failure (engine.FailedStep).
			return sc, internalError(stderr, "the scan did not complete (step: resolve the user roots)")
		}
		sc.host.home, sc.host.user = r.Home(), r.Roots()
	}

	if sf.scope == "user" {
		// No repository unit: only the flags and --config select rules.
		sel, set, code := selectRules(ctx, sf, all, "", sf.minSeverity, stderr)
		if code != ExitOK {
			return sc, code
		}

		r, err := engine.Scan(ctx, engine.Options{
			Home: home, Rules: sel.Run, Scope: sf.scope, MaxDepth: sf.maxDepth, UnitLabel: sf.unitLabel,
			DetectVersions: sf.detectVersions, Detector: engine.NewDetector(), Feed: fd, UserAllowLists: set.userLists,
		})
		if err != nil {
			return sc, scanFailed(stderr, err)
		}

		if code := suppress(ctx, sf, discover.Unit{}, today, &r, &sc, stderr); code != ExitOK {
			return sc, code
		}

		recordJUnitRules(&sc, &r, sel)
		merge(&sc, r)

		return sc, ExitOK
	}

	indexPath := ""
	if sf.staged {
		indexPath = paths.GitIndexFromProcess()
		if indexPath != "" && len(sf.paths) > 1 {
			_, _ = fmt.Fprintln(stderr, "secruna scan: GIT_INDEX_FILE requires one repository")
			return sc, ExitUsage
		}
	}
	paths := sf.paths
	if len(paths) == 0 {
		paths = []string{"."}
	}

	// Every unit is resolved first, so that the version detection knows
	// every scanned root of the run (SEC-13).
	units, scanPaths, reason, code := resolveUnits(ctx, sf, paths, stderr)
	if code != ExitOK {
		return sc, code
	}
	if indexPath != "" && len(units) > 1 {
		_, _ = fmt.Fprintln(stderr, "secruna scan: GIT_INDEX_FILE requires one repository")
		return sc, ExitUsage
	}
	if reason != "" {
		sc.res.Complete, sc.res.IncompleteReason = false, reason
	}

	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if err != nil {
			return sc, internalError(stderr, "a PATH could not be resolved")
		}
		sc.host.args = append(sc.host.args, abs)
	}

	roots := slices.Clone(paths)
	for i, u := range units {
		roots = append(roots, u.Root)
		sc.host.addUnit(u.ID, u.Root, scanPaths[i])
	}

	det := engine.NewDetector(roots...)
	for i, p := range scanPaths {
		u := units[i]
		changed := slices.Clone(sf.configChanged)
		if sf.prBase != nil {
			paths, err := sf.prBase.Changed(ctx, u.Root)
			if err != nil {
				_, _ = fmt.Fprintf(stderr, "secruna scan: %s\n", err)
				return sc, ExitUsage
			}
			changed = append(changed, paths...)
			slices.Sort(changed)
			changed = slices.Compact(changed)
			if len(changed) > maxConfigChanged {
				// The merged list keeps the --config-changed limit; refuse
				// rather than drop paths from SCN-710.
				_, _ = fmt.Fprintln(stderr, "secruna scan: changed scan configuration paths exceed 202")
				return sc, ExitUsage
			}
		}

		sel, set, code := selectRules(ctx, sf, all, u.Root, sf.minSeverity, stderr)
		if code != ExitOK {
			return sc, code
		}

		r, err := engine.Scan(ctx, engine.Options{Paths: []string{p}, UnitID: u.ID, Home: home, Rules: sel.Run, ExcludePaths: set.walk.ExcludePaths, MaxFileBytes: set.walk.MaxFileBytes, AllowLists: set.lists, UserAllowLists: set.userLists, Scope: sf.scope, MaxDepth: sf.maxDepth, UnitLabel: sf.unitLabel, Staged: sf.staged, GitIndexFile: indexPath, DetectVersions: sf.detectVersions, Detector: det, Feed: fd, ConfigChanged: changed})
		if errors.Is(err, engine.ErrExcludePaths) {
			_, _ = fmt.Fprintf(stderr, "secruna scan: invalid scan configuration: walk.exclude_paths holds more than %d entries, a glob longer than %d bytes or a malformed glob\n", discover.MaxExcludePaths, discover.MaxGlobBytes)
			return sc, ExitUsage
		}

		if errors.Is(err, engine.ErrUsage) {
			if sf.staged {
				_, _ = fmt.Fprintln(stderr, "secruna scan: staged repository or index cannot be read")
			} else {
				_, _ = fmt.Fprintln(stderr, "secruna scan: each PATH must be a directory inside a git work tree, one PATH per work tree")
			}
			return sc, ExitUsage
		}

		if err != nil {
			return sc, scanFailed(stderr, err)
		}

		custom := slices.DeleteFunc(slices.Clone(sel.Run), func(r *rules.Rule) bool { return r.Release != rules.CustomRelease })
		r.Findings, r.NotAssessed = rules.ScopeCustom(u.ID, custom, r.Findings, r.NotAssessed)

		for _, s := range sel.Skipped {
			r.NotAssessed = append(r.NotAssessed, schema.NotAssessed{RuleID: s.Rule, Unit: u.ID, Reason: s.Reason})
		}

		if code := suppress(ctx, sf, u, today, &r, &sc, stderr); code != ExitOK {
			return sc, code
		}

		sc.minSev[u.ID] = sel.MinSeverity
		recordJUnitRules(&sc, &r, sel)
		merge(&sc, r)
	}

	return sc, ExitOK
}

// resolveUnits resolves each PATH to its unit. A directory outside any git
// work tree is searched to --max-depth for work trees (scan-engine §2.6,
// FR-1.2); each one found is a unit of its own and is named on stderr. It
// returns the units, the PATH to scan for each, the incomplete reason of a
// search that could not read everything ("" when complete), and the exit
// code. A PATH that names no work tree, or one already named, exits 2. Two
// clones of one remote are two units (numberClones).
func resolveUnits(ctx context.Context, sf *scanFlags, paths []string, stderr io.Writer) ([]discover.Unit, []string, string, int) {
	var (
		units     []discover.Unit
		scanPaths []string
		reason    string
	)

	dup := func(u discover.Unit) bool {
		return slices.ContainsFunc(units, func(o discover.Unit) bool { return o.Root == u.Root })
	}

	for _, p := range paths {
		u, err := engine.ResolveUnit(ctx, p)
		if err != nil && !errors.Is(err, engine.ErrUsage) {
			return nil, nil, "", internalError(stderr, "a PATH could not be resolved")
		}

		if err == nil {
			if dup(u) {
				_, _ = fmt.Fprintln(stderr, "secruna scan: two PATH arguments name one git work tree; name each work tree once")
				return nil, nil, "", ExitUsage
			}
			units, scanPaths = append(units, u), append(scanPaths, p)
			continue
		}

		if fi, serr := os.Stat(p); serr != nil || !fi.IsDir() {
			_, _ = fmt.Fprintln(stderr, "secruna scan: each PATH must be an existing directory")
			return nil, nil, "", ExitUsage
		}

		found, why, code := searchWorkTrees(ctx, sf, p, stderr)
		if code != ExitOK {
			return nil, nil, "", code
		}
		if why != "" && reason == "" {
			reason = why
		}

		var names []string
		for _, f := range found {
			fu, err := engine.ResolveUnit(ctx, f.Root)
			if err != nil {
				return nil, nil, "", internalError(stderr, "a git work tree below a PATH could not be resolved")
			}
			rel := relName(p, f.Root)
			if dup(fu) {
				warn(sf, stderr, "skipped "+rel+": the same git work tree as another unit of this run")
				continue
			}
			units, scanPaths = append(units, fu), append(scanPaths, fu.Root)
			names = append(names, rel)
		}

		if !sf.quiet {
			_, _ = fmt.Fprintf(stderr, "secruna scan: a PATH is not in a git work tree; scanning %d found within --max-depth %d: %s\n",
				len(names), sf.maxDepth, strings.Join(names, ", "))
		}
	}

	numberClones(sf, units, stderr)

	return units, scanPaths, reason, ExitOK
}

// numberClones gives the second and later work trees of one unit id the
// suffixes #2, #3 in the order of their root paths, whatever the order of the
// PATHs, and names each on stderr (scan-engine §2.6 item 3).
func numberClones(sf *scanFlags, units []discover.Unit, stderr io.Writer) {
	byRoot := make([]*discover.Unit, len(units))
	for i := range units {
		byRoot[i] = &units[i]
	}
	slices.SortFunc(byRoot, func(a, b *discover.Unit) int { return cmp.Compare(a.Root, b.Root) })

	seen := map[string]int{}
	for _, u := range byRoot {
		id := u.ID
		if seen[id]++; seen[id] > 1 {
			u.ID = fmt.Sprintf("%s#%d", id, seen[id])
			warn(sf, stderr, oneLine(filepath.Base(u.Root))+" has the unit id of another work tree of this run and is reported as "+oneLine(u.ID))
		}
	}
}

// noWorkTree is the message for a directory with no git work tree in or
// below it within --max-depth.
const noWorkTree = "secruna scan: no git work tree in or below a PATH within --max-depth %d; " +
	"name a directory inside a work tree, raise --max-depth (up to 10), or use --scope user for this machine's agent configuration\n"

// searchWorkTrees searches the directory p, which lies in no work tree, for
// the work trees within --max-depth. A discovered directory without git state
// is not scannable as a repository unit and is left out. It returns the
// units found, the incomplete reason when a directory could not be read or a
// walk limit stopped the search, and the exit code (2 when none is found).
func searchWorkTrees(ctx context.Context, sf *scanFlags, p string, stderr io.Writer) ([]discover.Unit, string, int) {
	if sf.maxDepth < 1 {
		_, _ = fmt.Fprintf(stderr, noWorkTree, sf.maxDepth)
		return nil, "", ExitUsage
	}

	d, err := discover.Discover(ctx, []string{p}, discover.MultiConfig{MaxDepth: sf.maxDepth})
	if errors.Is(err, discover.ErrUsage) {
		_, _ = fmt.Fprintf(stderr, noWorkTree, sf.maxDepth)
		return nil, "", ExitUsage
	}
	if err != nil {
		return nil, "", internalError(stderr, "the search for git work trees below a PATH failed")
	}

	var found []discover.Unit
	for _, u := range d.Units {
		if u.GitDir != "" {
			found = append(found, u)
		}
	}
	if len(found) == 0 {
		_, _ = fmt.Fprintf(stderr, noWorkTree, sf.maxDepth)
		return nil, "", ExitUsage
	}

	reason := ""
	if !d.Complete {
		reason = discover.IncompleteWalkLimit
	}
	for _, x := range d.Diagnostics {
		if x.Code == discover.DiagPermissionDenied {
			warn(sf, stderr, "a directory below a PATH could not be read in the search for git work trees: "+oneLine(x.Path))
			if reason == "" {
				reason = discover.DiagPermissionDenied
			}
		}
	}

	return found, reason, ExitOK
}

// relName is root relative to the PATH p with / separators and no
// unprintable characters, for a message on stderr.
func relName(p, root string) string {
	base, err := filepath.Abs(p)
	if err == nil {
		if resolved, rerr := filepath.EvalSymlinks(base); rerr == nil {
			base = resolved
		}
	}
	rel, err := filepath.Rel(base, root)
	if err != nil {
		rel = filepath.Base(root)
	}
	return oneLine(filepath.ToSlash(rel))
}

// recordJUnitRules preserves selection evidence separately from findings and coverage.
func recordJUnitRules(sc *scanned, res *engine.Result, sel rules.Selected) {
	for _, u := range res.Units {
		for _, r := range sel.Run {
			sc.junitRules[u.ID] = append(sc.junitRules[u.ID], report.RuleInfo{ID: r.ID, ASI: r.ASI})
		}
		// One not_assessed record per skipped rule and unit, the user unit
		// included, in every output format (scan-engine §4.12).
		for _, skip := range sel.Skipped {
			if !slices.ContainsFunc(res.NotAssessed, func(na schema.NotAssessed) bool { return na.Unit == u.ID && na.RuleID == skip.Rule }) {
				res.NotAssessed = append(res.NotAssessed, schema.NotAssessed{Unit: u.ID, RuleID: skip.Rule, Reason: skip.Reason})
			}
		}
	}
}

// selectRules loads the scan configuration of the unit at root ("" for no
// repository) and applies the rule selection (scan-engine §4.12). It also
// returns the settings of that configuration for the engine. An invalid
// configuration, custom rule or selection exits 2.
func selectRules(ctx context.Context, sf *scanFlags, all []*rules.Rule, root, minSev string, stderr io.Writer) (rules.Selected, unitSettings, int) {
	cfg := config.Default()

	if sf.config != "" || root != "" {
		var c *config.Config
		var err error
		if sf.prBase != nil {
			c = config.Default()
			if sf.prBase.Config != nil {
				c, err = config.Parse(ctx, sf.prBase.Config)
			}
		} else {
			c, err = config.Load(ctx, config.Source{UnitDir: root, ConfigFile: sf.config, IgnoreRepoConfig: sf.ignoreRepoConf || root == ""})
		}
		if err != nil {
			var inv *config.InvalidError
			if errors.As(err, &inv) {
				_, _ = fmt.Fprintf(stderr, "secruna scan: invalid scan configuration: %s\n", inv.Error())
				return rules.Selected{}, unitSettings{}, ExitUsage
			}

			return rules.Selected{}, unitSettings{}, internalError(stderr, "the scan configuration cannot be loaded")
		}

		cfg = c
	}

	custom, err := unitCustomRules(sf, cfg, all, root)
	if errors.Is(err, errCustomDir) {
		_, _ = fmt.Fprintf(stderr, "secruna scan: invalid scan configuration: %s\n", err)
		return rules.Selected{}, unitSettings{}, ExitUsage
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "secruna scan: rule_invalid: %s\n", err)
		return rules.Selected{}, unitSettings{}, ExitUsage
	}
	all = slices.Concat(all, custom)

	sel, err := rules.Select(all, rules.Selection{
		Rules: sf.rules, SkipRules: sf.skipRules, MinSeverity: minSev, Experimental: sf.experimental,
		ConfigInclude: cfg.Rules.Include, ConfigExclude: cfg.Rules.Exclude, ConfigMinSeverity: cfg.Rules.MinSeverity,
	})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "secruna scan: --rule and --skip-rule take rule ids or globs (SCN-6*) that select at least one rule")
		return rules.Selected{}, unitSettings{}, ExitUsage
	}

	for _, id := range sel.Deprecated {
		warn(sf, stderr, "rule "+id+" is deprecated")
	}

	set := unitSettings{lists: allowListValues(cfg), userLists: allowListValues(config.Default())}
	if root != "" {
		set.walk = cfg.Walk
	}

	if sf.config != "" {
		set.userLists = set.lists
	}

	return sel, set, ExitOK
}

// unitSettings are the parts of a scan configuration that the engine applies.
type unitSettings struct {
	// walk is for the repository walk (scan-engine §2.5 steps 4 and 7); zero
	// without a repository.
	walk config.Walk
	// lists are the allow-lists for the repository unit, userLists those for
	// the user unit: only --config, as for suppressions, because a repository
	// must not lower a finding of the user's own configuration.
	lists, userLists model.Value
}

// allowListValues is cfg's allow-lists in the form of the configuration
// schema, which in_config reads (scan-engine §7.1). A list that cfg does not
// set is empty. accept_tag_pinning_for is not applied yet (the text of SCN-606
// says so): one that is set stays unknown, so that no rule takes it as empty.
func allowListValues(cfg *config.Config) model.Value {
	var none model.Loc

	list := func(entries []string) model.Value {
		items := make([]model.Value, len(entries))
		for i, e := range entries {
			items[i] = model.NewString(e, "", none)
		}

		return model.NewList(items, none)
	}

	owners := list(nil)
	if len(cfg.AcceptTagPinningFor) > 0 {
		owners = model.NewUnknown("unsupported_in_mode", none)
	}

	return model.NewMap([]model.Member{
		{Key: "trusted_hosts", Value: list(cfg.TrustedHosts)},
		{Key: "trusted_marketplaces", Value: list(cfg.TrustedMarketplaces)},
		{Key: "readonly_servers", Value: list(cfg.ReadonlyServers)},
		{Key: "trusted_helpers", Value: list(cfg.TrustedHelpers)},
		{Key: "accept_tag_pinning_for", Value: owners},
		{Key: "gha", Value: model.NewMap([]model.Member{{Key: "expected_write_scopes", Value: list(cfg.GHA.ExpectedWriteScopes)}}, none)},
	}, none)
}

// errCustomDir refuses a base rules.custom_dir that the base copies lack.
var errCustomDir = errors.New("with --pr-base-dir, rules.custom_dir is outside " + rules.CustomDir)

// unitCustomRules loads the custom rules of the unit at root (scan-engine
// §4.13), none for root "". On a pull request (--pr-base-dir) they are the
// base copies, never the head files. The base snapshot holds only
// .secruna/rules: a rules.custom_dir elsewhere is errCustomDir, so that its
// rules are not left out of a report that then looks clean (§10.6).
func unitCustomRules(sf *scanFlags, cfg *config.Config, builtin []*rules.Rule, root string) ([]*rules.Rule, error) {
	if root == "" || (cfg.Rules.Custom != nil && !*cfg.Rules.Custom) {
		return nil, nil
	}

	dir := cmp.Or(cfg.Rules.CustomDir, rules.CustomDir)

	if sf.prBase != nil {
		dir = path.Clean(dir)
		if dir != rules.CustomDir && !strings.HasPrefix(dir, rules.CustomDir+"/") {
			return nil, errCustomDir
		}

		set, err := rules.LoadCustomCopies(sf.prBase.RuleFiles(), dir, builtin, rules.BuiltinRegistry())
		if err != nil {
			return nil, errors.New("--pr-base-dir: " + escapeErrors(err))
		}
		return set, nil
	}

	if sf.ignoreRepoConf {
		return nil, nil
	}

	return customRules(root, dir, builtin)
}

// suppress applies the suppressions of the repository unit u (zero for no
// repository) to r and keeps the suppressed findings in sc (scan-engine
// §7.1, FR-1.11): those of --config, for every unit, when it is given, else
// those of <root>/.secruna/scan.yaml, for the findings of u only, unless
// --ignore-repo-config: with --scope all, r also holds the findings of the
// user unit, which a repository must not hide. The source of a
// --config entry is the literal "--config", so that no host path enters the
// result. An invalid entry exits 2; an unreadable file exits 3, and nothing
// is suppressed then.
func suppress(ctx context.Context, sf *scanFlags, u discover.Unit, today string, r *engine.Result, sc *scanned, stderr io.Writer) int {
	files := baseline.Files{IgnoreRepoConfig: sf.ignoreRepoConf || u.Root == ""}

	var err error

	switch {
	case sf.prBase != nil:
		if sf.prBase.Config != nil {
			files.ConfigName = "--pr-base-dir"
			files.Config = sf.prBase.Config
		}
	case sf.config != "":
		files.ConfigName = "--config"
		files.Config, err = readScanConfig(ctx, sf.config)
	case !files.IgnoreRepoConfig:
		files.Repo, err = readScanConfig(ctx, filepath.Join(u.Root, filepath.FromSlash(baseline.RepoConfigPath)))
		if errors.Is(err, fs.ErrNotExist) {
			files.Repo, err = nil, nil
		}
	}

	if err != nil {
		return internalError(stderr, "the scan configuration cannot be read")
	}

	entries, err := baseline.Load(files)
	if err != nil {
		var inv *baseline.InvalidError
		if errors.As(err, &inv) {
			_, _ = fmt.Fprintf(stderr, "secruna scan: invalid scan configuration: %s\n", inv.Error())
			return ExitUsage
		}

		return internalError(stderr, "the suppressions cannot be loaded")
	}

	if len(entries) == 0 {
		return ExitOK
	}

	var others []schema.Finding

	own := r.Findings
	if sf.prBase != nil || sf.config == "" {
		own = nil
		for _, f := range r.Findings {
			if f.Unit == u.ID {
				own = append(own, f)
			} else {
				others = append(others, f)
			}
		}
	}

	out, err := baseline.Apply(own, entries, today)
	if err != nil {
		return internalError(stderr, "the suppressions cannot be applied")
	}

	r.Findings = append(out.Findings, others...)
	r.Diagnostics = append(r.Diagnostics, out.Diagnostics...)
	sc.suppressed = append(sc.suppressed, out.Suppressed...)

	return ExitOK
}

// readScanConfig reads a scan configuration file of at most 256 KiB, the
// limit of internal/scan/config; it must be a regular file.
func readScanConfig(ctx context.Context, name string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("cli: read the scan configuration: %w", err)
	}

	fi, err := os.Stat(name)
	if err != nil {
		return nil, fmt.Errorf("cli: read the scan configuration: %w", err)
	}

	if !fi.Mode().IsRegular() || fi.Size() > maxScanConfig {
		return nil, errors.New("cli: the scan configuration is not a regular file of at most 256 KiB")
	}

	f, err := os.Open(name) //nolint:gosec // G304: the --config path or <unit>/.secruna/scan.yaml, which config.Load has read.
	if err != nil {
		return nil, fmt.Errorf("cli: read the scan configuration: %w", err)
	}

	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxScanConfig+1))
	if err != nil || len(data) > maxScanConfig {
		return nil, errors.New("cli: the scan configuration cannot be read")
	}

	return data, nil
}

// maxScanConfig is the largest scan configuration read (internal/scan/config).
const maxScanConfig = 256 << 10

// merge adds the result of one engine run to the run. --scope all scans the
// user unit with every PATH, each time with the rules and suppressions of
// that repository: what an earlier PATH recorded for it is not added again,
// and a finding that any PATH reports is reported, not suppressed.
func merge(sc *scanned, r engine.Result) {
	dropRepeated(&sc.res, &r)

	sc.res.Units = append(sc.res.Units, r.Units...)
	sc.res.Findings = append(sc.res.Findings, r.Findings...)
	sc.res.Diagnostics = append(sc.res.Diagnostics, r.Diagnostics...)
	sc.res.NotAssessed = append(sc.res.NotAssessed, r.NotAssessed...)
	sc.res.Executed = append(sc.res.Executed, r.Executed...)
	sc.res.ExecutedPrograms = append(sc.res.ExecutedPrograms, r.ExecutedPrograms...)
	sc.res.Versions = append(sc.res.Versions, r.Versions...)
	sc.res.Nodes = append(sc.res.Nodes, r.Nodes...)
	sc.res.ConfigFiles = append(sc.res.ConfigFiles, r.ConfigFiles...)

	if !r.Complete && sc.res.Complete {
		sc.res.Complete, sc.res.IncompleteReason = false, r.IncompleteReason
	}

	reported := make(map[string]bool, len(sc.res.Findings)+len(sc.suppressed))
	for _, f := range sc.res.Findings {
		reported[f.ID] = true
	}

	sc.suppressed = slices.DeleteFunc(sc.suppressed, func(s schema.Suppressed) bool {
		drop := reported[s.Finding.ID]
		reported[s.Finding.ID] = true

		return drop
	})
}

// dropRepeated removes from r the records of a unit that res already holds.
// The nodes and configuration files of such a unit do not depend on the
// PATH; its findings, diagnostics and not_assessed records may, so only
// those res holds are removed.
func dropRepeated(res, r *engine.Result) {
	held := make(map[string]bool, len(res.Units))
	for _, u := range res.Units {
		held[u.ID] = true
	}

	if !slices.ContainsFunc(r.Units, func(u engine.UnitResult) bool { return held[u.ID] }) {
		return
	}

	findings := make(map[string]bool, len(res.Findings))
	for _, f := range res.Findings {
		findings[f.ID] = true
	}

	diagnostics := make(map[schema.Diagnostic]bool, len(res.Diagnostics))
	for _, d := range res.Diagnostics {
		diagnostics[d] = true
	}

	notAssessed := make(map[schema.NotAssessed]bool, len(res.NotAssessed))
	for _, n := range res.NotAssessed {
		notAssessed[n] = true
	}

	r.Units = slices.DeleteFunc(r.Units, func(u engine.UnitResult) bool { return held[u.ID] })
	r.Findings = slices.DeleteFunc(r.Findings, func(f schema.Finding) bool { return held[f.Unit] && findings[f.ID] })
	r.Diagnostics = slices.DeleteFunc(r.Diagnostics, func(d schema.Diagnostic) bool { return held[d.Unit] && diagnostics[d] })
	r.NotAssessed = slices.DeleteFunc(r.NotAssessed, func(n schema.NotAssessed) bool { return held[n.Unit] && notAssessed[n] })
	r.Nodes = slices.DeleteFunc(r.Nodes, func(n model.Node) bool { return held[n.Unit] })
	r.ConfigFiles = slices.DeleteFunc(r.ConfigFiles, func(f engine.ConfigFile) bool { return held[f.Unit] })
}

// applyBaseline keeps the current findings for --write-baseline and moves
// the findings of --baseline FILE out of the reported ones (scan-engine
// §7.2). An unreadable or invalid baseline exits 2.
func applyBaseline(sf *scanFlags, sc *scanned, stderr io.Writer) int {
	sc.current = slices.Clone(sc.res.Findings)

	if sf.baseline == "" && (sf.prBase == nil || sf.prBase.Baseline == nil) {
		return ExitOK
	}

	var reader io.Reader
	if sf.prBase != nil {
		reader = bytes.NewReader(sf.prBase.Baseline)
	} else {
		f, err := os.Open(sf.baseline)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "secruna scan: baseline_invalid: the baseline file cannot be read")
			return ExitUsage
		}
		defer func() { _ = f.Close() }()
		reader = f
	}
	file, err := baseline.Read(reader)
	if err != nil {
		var fe *baseline.FileError
		if errors.As(err, &fe) {
			_, _ = fmt.Fprintf(stderr, "secruna scan: %s\n", fe.Error())
			return ExitUsage
		}

		return internalError(stderr, "the baseline cannot be read")
	}

	applied := baseline.Split(sc.res.Findings, file, nil)
	sc.res.Findings = applied.Findings
	sc.res.Diagnostics = append(sc.res.Diagnostics, applied.Diagnostics...)
	sc.baseline = &applied.Summary

	return ExitOK
}

// readPrevious reads the previous result of --compare FILE (scan-engine
// §7.3); nil without --compare. A file that cannot be read or is not a
// valid secruna.scan/v1 result exits 2 before the scan; the text never
// quotes the file.
func readPrevious(sf *scanFlags, stderr io.Writer) (*schema.Result, int) {
	if sf.compare == "" {
		return nil, ExitOK
	}

	f, err := os.Open(sf.compare)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "secruna scan: compare_invalid: the previous result cannot be read")
		return nil, ExitUsage
	}

	defer func() { _ = f.Close() }()

	prev, err := baseline.ReadPrevious(f)
	if err != nil {
		var pe *baseline.PreviousError
		if errors.As(err, &pe) {
			_, _ = fmt.Fprintf(stderr, "secruna scan: %s\n", pe.Error())
			return nil, ExitUsage
		}

		return nil, internalError(stderr, "the previous result cannot be read")
	}

	return &prev, ExitOK
}

// compareWith compares the reported findings of sc with the previous
// result. Every other finding of the run (suppressed, baselined, hidden by
// --min-severity) is present, so it is never fixed. A previous finding is
// fixed only if this run assessed it: complete, its rule ran on its unit, no
// not_assessed entry or error diagnostic concerns it.
func compareWith(sf *scanFlags, sc *scanned, prev schema.Result) baseline.Comparison {
	present := slices.Clone(sc.current)
	for _, s := range sc.suppressed {
		present = append(present, s.Finding)
	}

	ran := make(map[string][]string, len(sc.junitRules))
	for unit, rs := range sc.junitRules {
		for _, r := range rs {
			ran[unit] = append(ran[unit], r.ID)
		}
	}

	return baseline.Compare(prev, sf.compare, baseline.Current{
		Reported: sc.res.Findings, Present: present, Complete: sc.res.Complete, Rules: ran,
		NotAssessed: sc.res.NotAssessed, Diagnostics: sc.res.Diagnostics,
	})
}

// coverageOf is what the run covered, for the warnings about a previous
// result of another coverage.
func coverageOf(sf *scanFlags, sc *scanned) baseline.Coverage {
	c := baseline.Coverage{RulesVersion: rulesVersion, Scope: sf.scope}
	for _, u := range sc.res.Units {
		c.Units = append(c.Units, u.ID)
	}

	return c
}

// compareReported sets the comparison of sc with the previous result; none
// without --compare (prev nil).
func compareReported(sf *scanFlags, sc *scanned, prev *schema.Result) {
	if prev == nil {
		return
	}

	c := compareWith(sf, sc, *prev)
	sc.comparison = &c
}

// failOnNew is the exit code under --fail-on-new (scan-engine §7.3): only
// new findings count, and only they keep the counts_for_fail_on that
// scanExit set for --fail-on; --strict applies as without it.
func failOnNew(findings []schema.Finding, c baseline.Comparison, diags []schema.Diagnostic, complete, strict bool, failOn string) int {
	isNew := make(map[[2]string]bool, len(c.NewFindings))
	for _, f := range c.NewFindings {
		isNew[[2]string{f.Unit, f.Fingerprint}] = true
	}

	for i := range findings {
		if !isNew[[2]string{findings[i].Unit, findings[i].Fingerprint}] {
			counts := false
			findings[i].CountsForFailOn = &counts
		}
	}

	code := scanExit(nil, diags, complete, strict, failOn)
	if baseline.FailsOnNew(c) {
		code = max(code, ExitFindings)
	}

	return code
}

// hideBelowMin drops the findings below their unit's --min-severity and
// counts them in hidden (summary.hidden, scan-engine §5.6).
func hideBelowMin(findings []schema.Finding, minSev map[string]string, hidden *int) []schema.Finding {
	kept := make([]schema.Finding, 0, len(findings))

	for _, f := range findings {
		k, h := rules.ApplyMinSeverity([]schema.Finding{f}, minSev[f.Unit], func(x schema.Finding) string { return x.Severity })
		kept = append(kept, k...)
		*hidden += h
	}

	return kept
}

// warn writes a warning to stderr unless --quiet is given.
func warn(sf *scanFlags, stderr io.Writer, text string) {
	if !sf.quiet {
		_, _ = fmt.Fprintf(stderr, "secruna scan: warning: %s\n", text)
	}
}

// runFlags are the flags recorded in run.flags besides --deterministic and
// --today, which report.Finish records.
func runFlags(sf *scanFlags) []string {
	var out []string

	for _, f := range []struct {
		on   bool
		name string
	}{
		{sf.strict, "--strict"},
		{sf.staged, "--staged"},
		{sf.experimental, "--experimental"},
		{sf.ignoreRepoConf, "--ignore-repo-config"},
		{sf.report != "", "--report=" + sf.report},
		{sf.baseline != "", "--baseline"},
		{sf.compare != "", "--compare"},
		{sf.failOnNew, "--fail-on-new"},
		{sf.prBaseDir != "", "--pr-base-dir"},
		{sf.config != "", "--config"},
		{len(sf.configChanged) > 0, "--config-changed"},
		{sf.detectVersions, "--detect-versions"},
	} {
		if f.on {
			out = append(out, f.name)
		}
	}

	return out
}

// scanFailed reports an internal error of engine.Scan with the step it
// happened in. The text of err may carry a path and is never printed.
func scanFailed(stderr io.Writer, err error) int {
	what := "the scan did not complete"
	if step := engine.FailedStep(err); step != "" {
		what += " (step: " + step + ")"
	}

	return internalError(stderr, what)
}

func internalError(stderr io.Writer, what string) int {
	_, _ = fmt.Fprintf(stderr, "secruna scan: internal error: %s\n", what)
	return ExitInternal
}

// buildVersionPattern is the form of tool.version in the result schema. It is
// compiled on use for the reason given at sarifCategoryPattern.
const buildVersionPattern = `^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`

// trimV is the build version without its leading v. One that is not a
// semantic version, such as the commit that git describe gives without a tag,
// becomes a pre-release of 0.0.0: as it is, it would make every result
// invalid.
func trimV(v string) string {
	v = strings.TrimPrefix(v, "v")

	valid := regexp.MustCompile(buildVersionPattern)
	for _, candidate := range []string{v, "0.0.0-" + v} {
		if valid.MatchString(candidate) {
			return candidate
		}
	}

	return "0.0.0-dev"
}
