// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sarif

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

// Constants of the mapping table of scan-engine §6.1.
const (
	schemaURI       = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
	toolName        = "Secruna Scan"
	informationURI  = "https://secruna.com/docs/scan"
	helpURIPrefix   = "https://secruna.com/docs/rules/"
	srcRoot         = "%SRCROOT%"
	defaultCategory = "secruna-scan"
	userUnit        = "user" // id of the user unit without a label
	maxRuns         = 20
	maxMessage      = 1000
	maxDescription  = 1024
	maxName         = 255
	maxRelated      = 10
	maxTags         = 10
	maxValue        = 512 // SEC-14: one value from scanned content

	// maxEvidenceDepth is the deepest nesting of properties.evidence, the limit
	// the parser sets on a scanned file; tooDeep stands for what lies deeper.
	maxEvidenceDepth = 128
	tooDeep          = "…[nested too deep]"
)

// CodeUnreadable is the code of the notification that a member of the result
// (tool, run or coverage) is absent or unreadable, so its values are empty.
const CodeUnreadable = "sarif_input_unreadable"

// Errors of Render. None of them carries a value of the result.
var (
	ErrTooManyRuns = errors.New("sarif: more than 20 runs in one file; use --sarif-split DIR")
	ErrNoResult    = errors.New("sarif: no result")
	ErrNoUnits     = errors.New("sarif: result has no units")
	ErrPath        = errors.New("sarif: finding path is not unit-relative")
	ErrSeverity    = errors.New("sarif: unknown severity")
	ErrFingerprint = errors.New("sarif: malformed fingerprint")
	ErrUnit        = errors.New("sarif: finding of a unit the result does not list")
)

// Options configures Render and Files.
type Options struct {
	Category    string          // prefix of automationDetails.id; "secruna-scan" when empty
	Rules       map[string]Rule // rule metadata by rule id
	IncludeUser bool            // add user-scope findings in a separate run (--sarif-include-user)
	Split       bool            // one file per run (--sarif-split)
	gzipLimit   int             // tests only: the gzip size limit; maxGzipBytes when 0
}

// levels maps a Secruna severity to the SARIF level and security-severity
// (empty for info).
var levels = map[string][2]string{ //nolint:gochecknoglobals // read-only mapping table of scan-engine §6.1
	"critical": {"error", "9.5"},
	"high":     {"error", "8.0"},
	"medium":   {"warning", "5.5"},
	"low":      {"note", "3.0"},
	"info":     {"note", ""},
}

// item is a finding with the suppression that hid it, if any.
type item struct {
	f   schema.Finding
	sup *schema.Suppression
}

// Render maps a scan result to one SARIF 2.1.0 log: one run per unit, the
// user units last (scan-engine §6.1). The run of a user unit has its findings
// only with IncludeUser. It refuses input it cannot map faithfully: an
// unknown severity, a malformed fingerprint, a path that is not
// unit-relative (logical in the user run), a finding of an unlisted unit, no
// units or more than 20 runs. The limits of limits.go apply; Files also
// returns their warnings.
func Render(res *schema.Result, opts Options) ([]byte, error) {
	opts.Split = false

	files, _, err := Files(res, opts)
	if err != nil {
		return nil, err
	}

	return files[0].Data, nil
}

// unitRun is the run of one unit, or of the user scope, with its unit id,
// which names its split file (fileName).
type unitRun struct {
	unit string
	run  Run
}

// isUserUnit reports whether unit is a user unit: user, or user:<label> with a
// unit label or after a merge (scan-engine §2.1, §6.6).
func isUserUnit(unit string) bool {
	return unit == userUnit || strings.HasPrefix(unit, userUnit+":")
}

// buildRuns maps res to its runs and returns the sarif_truncated warnings.
func buildRuns(res *schema.Result, opts Options) ([]unitRun, []schema.Diagnostic, error) {
	if res == nil {
		return nil, nil, ErrNoResult
	}

	units, err := unitIDs(res.Units)
	if err != nil {
		return nil, nil, err
	}

	byUnit := map[string][]item{}
	counts := map[string]map[string]int{} // run, ASI category: reported findings, also those the run leaves out

	var user []item // user-scope findings of no listed user unit

	add := func(f schema.Finding, sup *schema.Suppression) error {
		listed := slices.Contains(units, f.Unit)
		if f.Scope != "user" && !listed {
			return ErrUnit
		}

		listedUser := listed && isUserUnit(f.Unit)

		if sup == nil {
			run := f.Unit
			if f.Scope == "user" && !listedUser {
				run = userUnit
			}

			countFinding(counts, run, f.ASI)
		}

		switch {
		case (f.Scope == "user" || listedUser) && !opts.IncludeUser: // also local/managed configuration in the user unit (§6.1)
		case f.Scope == "user" && !listedUser:
			user = append(user, item{f, sup})
		default:
			byUnit[f.Unit] = append(byUnit[f.Unit], item{f, sup})
		}

		return nil
	}

	for _, f := range res.Findings {
		if err := add(f, nil); err != nil {
			return nil, nil, err
		}
	}

	for i := range res.Suppressed {
		if err := add(res.Suppressed[i].Finding, &res.Suppressed[i].Suppression); err != nil {
			return nil, nil, err
		}
	}

	head := header(res)
	unitGaps := newGaps(res.NotAssessed, units, head.categories)
	category := cmp.Or(opts.Category, defaultCategory)
	runs := make([]unitRun, 0, len(units)+1)

	var diags []schema.Diagnostic

	build := func(unit string, items []item, isUser bool) error {
		items, dropped := truncate(items)

		h := head
		h.coverage = unitCoverage(h, unitGaps, unit, units, counts[unit])

		run, err := buildRun(res, h, unit, category, items, opts.Rules, isUser)
		if err != nil {
			return err
		}

		if dropped > 0 {
			d := truncated(unit, dropped)
			diags = append(diags, d)
			run.Invocations[0].Notifications = append(run.Invocations[0].Notifications,
				Notification{Descriptor: DescriptorRef{ID: d.Code}, Level: "warning", Message: Text{Text: d.Message}})
		}

		if isUser && !opts.IncludeUser { // without its findings the run names no path of the home directory
			for i := range run.Invocations[0].Notifications {
				run.Invocations[0].Notifications[i].Locations = nil
			}
		}

		runs = append(runs, unitRun{unit, run})

		return nil
	}

	repos := slices.DeleteFunc(slices.Clone(units), isUserUnit)
	users := slices.DeleteFunc(slices.Clone(units), func(u string) bool { return !isUserUnit(u) })

	// User-scope findings of no listed user unit go to the run "user", which
	// is also there, empty, when the result lists no user unit.
	if opts.IncludeUser && !slices.Contains(users, userUnit) && (len(users) == 0 || len(user) > 0) {
		users = append(users, userUnit)
	}

	byUnit[userUnit] = append(byUnit[userUnit], user...)

	for _, u := range slices.Concat(repos, users) {
		if err := build(u, byUnit[u], isUserUnit(u)); err != nil {
			return nil, nil, err
		}
	}

	return runs, diags, nil
}

// head holds what every run repeats, and the coverage of one run.
type head struct {
	version, rulesVersion string
	feedVersion           *int
	complete              bool
	mergedRules           bool // the result merges results of different rule versions
	exitCode              int
	categories            map[string]asiCoverage    // coverage of the whole result
	coverage              map[string]CoverageStatus // coverage of the run (unitCoverage)
	unreadable            []string                  // members that are absent or unreadable
}

// asiCoverage is the coverage entry of one ASI category in the result.
type asiCoverage struct {
	Status           string   `json:"status"`
	Findings         int      `json:"findings"`
	Rules            []string `json:"rules"`
	RulesNotAssessed []string `json:"rules_not_assessed"`
}

func header(res *schema.Result) head {
	var tool struct {
		Version      string `json:"version"`
		RulesVersion string `json:"rules_version"`
		Feed         *struct {
			FeedVersion *int `json:"feed_version"`
		} `json:"feed"`
	}

	var run struct {
		Complete bool     `json:"complete"`
		ExitCode int      `json:"exit_code"`
		Flags    []string `json:"flags"`
	}

	var h head

	// An absent or unreadable member keeps its zero value (not complete, no
	// version, no coverage) and is named in a notification.
	read := func(name string, raw json.RawMessage, v any) bool {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || string(trimmed) == "null" || json.Unmarshal(raw, v) != nil {
			h.unreadable = append(h.unreadable, name)
			return false
		}

		return true
	}

	if read("tool", res.Tool, &tool) {
		h.version, h.rulesVersion = tool.Version, tool.RulesVersion
		if tool.Feed != nil {
			h.feedVersion = tool.Feed.FeedVersion
		}
	}

	if read("run", res.Run, &run) {
		h.complete, h.exitCode = run.Complete, run.ExitCode
		h.mergedRules = slices.ContainsFunc(run.Flags, func(f string) bool { return strings.HasPrefix(f, "merged_rules_versions=") })
	}

	if !read("coverage", res.Coverage, &h.categories) {
		h.categories = nil
	}

	return h
}

// countFinding adds one finding of run to each category of asi.
func countFinding(counts map[string]map[string]int, run string, asi []string) {
	if counts[run] == nil {
		counts[run] = map[string]int{}
	}

	for i, id := range asi {
		if !slices.Contains(asi[:i], id) {
			counts[run][id]++
		}
	}
}

// Statuses of a coverage entry (scan-engine §5.6).
const (
	assessed          = "assessed"
	partiallyAssessed = "partially_assessed"
	notAssessedStatus = "not_assessed"
)

// unitCoverage is the coverage of the run of unit; findings are its reported
// findings per category. The coverage of a result speaks for all its units, so
// it is that of the run only when the result has this one unit; otherwise the
// status is recomputed from the gaps of the unit by the rules of scan-engine
// §5.6. What the result does not show is never "assessed": a user scope it
// does not list as scanned, and a unit of a merge of different rule versions,
// which may come from the result that lacks a rule.
func unitCoverage(h head, g gaps, unit string, units []string, findings map[string]int) map[string]CoverageStatus {
	out := make(map[string]CoverageStatus, len(h.categories))

	for asi, c := range h.categories {
		switch {
		case !slices.Contains(units, unit):
			if c.Findings = findings[asi]; c.Findings == 0 {
				c.Status = notAssessedStatus
			} else if c.Status == assessed {
				c.Status = partiallyAssessed
			}
		case len(units) > 1:
			c.Status, c.Findings = g.status(unit, asi, c, h.complete && !h.mergedRules), findings[asi]
		}

		out[asi] = CoverageStatus{Status: c.Status, Findings: c.Findings}
	}

	return out
}

// gapKey names what was not assessed: a rule, or without one every rule of a
// category, or without either every rule.
type gapKey struct{ rule, asi string }

// gaps holds the not_assessed entries by unit, "" for the whole run. The value
// is false when the entry names one file only, which leaves the rest of the
// unit assessed.
type gaps map[string]map[gapKey]bool

func (g gaps) add(unit string, key gapKey, whole bool) {
	if g[unit] == nil {
		g[unit] = map[gapKey]bool{}
	}

	g[unit][key] = g[unit][key] || whole
}

// find reports whether rule has a gap in category asi of unit, and whether the
// gap is the whole unit.
func (g gaps) find(unit, rule, asi string) (gap, whole bool) {
	for _, u := range []string{"", unit} {
		for _, key := range []gapKey{{rule: rule}, {asi: asi}, {}} {
			w, ok := g[u][key]
			gap, whole = gap || ok, whole || w
		}
	}

	return gap, whole
}

// newGaps reads the gaps of a result. A rule that the coverage calls not
// assessed without an entry for a listed unit is a gap of every unit: which
// one it belongs to is unknown.
func newGaps(list []schema.NotAssessed, units []string, categories map[string]asiCoverage) gaps {
	g := gaps{}

	for _, n := range list {
		if n.RuleID != "" {
			g.add(n.Unit, gapKey{rule: n.RuleID}, true)
		} else {
			g.add(n.Unit, gapKey{asi: n.ASI}, n.Path == "")
		}
	}

	for asi, c := range categories {
		for _, rule := range c.RulesNotAssessed {
			if !slices.ContainsFunc(units, func(u string) bool { gap, _ := g.find(u, rule, asi); return gap }) {
				g.add("", gapKey{rule: rule}, false)
			}
		}
	}

	return g
}

// status is the status of category asi in unit. It keeps a status that is not
// assessed for the whole result, is unknown, or names no rules to go by.
func (g gaps) status(unit, asi string, c asiCoverage, complete bool) string {
	if c.Status != assessed && c.Status != partiallyAssessed || len(c.Rules) == 0 {
		return c.Status
	}

	partly, wholly := 0, 0

	for _, rule := range c.Rules {
		gap, whole := g.find(unit, rule, asi)

		switch {
		case whole:
			wholly++
		case gap:
			partly++
		}
	}

	// A rule outside the catalogue mapping is a gap of the category itself.
	unmapped := slices.ContainsFunc(c.RulesNotAssessed, func(rule string) bool { return !slices.Contains(c.Rules, rule) })

	switch {
	case wholly == len(c.Rules):
		return notAssessedStatus
	case wholly+partly > 0 || unmapped || !complete:
		return partiallyAssessed
	default:
		return assessed
	}
}

func unitIDs(raw json.RawMessage) ([]string, error) {
	var units []struct {
		ID string `json:"id"`
	}

	if err := json.Unmarshal(raw, &units); err != nil || len(units) == 0 {
		return nil, ErrNoUnits
	}

	ids := make([]string, 0, len(units))
	for _, u := range units {
		if u.ID == "" {
			return nil, ErrNoUnits
		}

		ids = append(ids, u.ID)
	}

	return ids, nil
}

func buildRun(res *schema.Result, h head, unit, category string, items []item, meta map[string]Rule, user bool) (Run, error) {
	ruleIDs := []string{}

	for _, it := range items {
		if !slices.Contains(ruleIDs, it.f.RuleID) {
			ruleIDs = append(ruleIDs, it.f.RuleID)
		}
	}

	slices.Sort(ruleIDs)

	rules := make([]Descriptor, 0, len(ruleIDs))

	for _, id := range ruleIDs {
		first := items[slices.IndexFunc(items, func(it item) bool { return it.f.RuleID == id })].f

		d, err := descriptor(id, meta[id], first)
		if err != nil {
			return Run{}, err
		}

		rules = append(rules, d)
	}

	results := make([]Result, 0, len(items))

	for _, it := range items {
		r, err := result(it, slices.Index(ruleIDs, it.f.RuleID), items, user)
		if err != nil {
			return Run{}, err
		}

		results = append(results, r)
	}

	var bases map[string]BaseID
	if !user { // the user run has logical file:// URIs and no %SRCROOT%
		bases = map[string]BaseID{srcRoot: {Description: Text{Text: "Root of the scanned unit " + cut(unit, maxValue)}}}
	}

	notes := notifications(res.Diagnostics, unit, user)
	for _, m := range h.unreadable {
		notes = append(notes, Notification{
			Descriptor: DescriptorRef{ID: CodeUnreadable}, Level: "error",
			Message: Text{Text: "The result member " + m + " is absent or unreadable; its values are left empty."},
		})
	}

	return Run{
		Tool: Tool{Driver: Driver{
			Name: toolName, Version: h.version, SemanticVersion: h.version,
			InformationURI: informationURI, Rules: rules,
		}},
		AutomationDetails:  AutomationDetails{ID: category + "/" + cut(unit, maxValue) + "/"},
		OriginalURIBaseIDs: bases,
		Invocations: []Invocation{{
			ExecutionSuccessful: h.complete && len(h.unreadable) == 0, ExitCode: h.exitCode, Notifications: notes,
		}},
		Results: results,
		Properties: map[string]RunSecruna{"secruna": {
			Schema: res.Schema, RulesVersion: h.rulesVersion, FeedVersion: h.feedVersion,
			Coverage: h.coverage, NotAssessed: notAssessed(res.NotAssessed, unit),
		}},
	}, nil
}

func descriptor(id string, m Rule, first schema.Finding) (Descriptor, error) {
	pick := func(a, b string) string {
		if a != "" {
			return a
		}

		return b
	}

	title := secrets.Redact(pick(m.Title, first.Title))
	sev := pick(m.Severity, first.Severity)
	conf := pick(m.Confidence, first.Confidence)
	target := pick(m.Target, first.Target)
	remediation := pick(m.Remediation, first.Remediation)

	asi := m.ASI
	if asi == nil {
		asi = first.ASI
	}

	lv, ok := levels[sev]
	if !ok {
		return Descriptor{}, ErrSeverity
	}

	// propertyBag.tags is uniqueItems in the OASIS schema.
	tags := []string{}
	for _, tag := range append([]string{"security", "secruna", target}, asi...) {
		if tag = strings.ToLower(tag); tag != "" && !slices.Contains(tags, tag) {
			tags = append(tags, tag)
		}
	}

	props := map[string]any{
		"tags":             tags[:min(len(tags), maxTags)],
		"precision":        conf,
		"problem.severity": map[string]string{"error": "error", "warning": "warning", "note": "recommendation"}[lv[0]],
	}
	if lv[1] != "" {
		props["security-severity"] = lv[1]
	}

	return Descriptor{
		ID:                   id,
		Name:                 cut(pick(m.Name, pascal(title)), maxName),
		ShortDescription:     Text{Text: cut(title, maxDescription)},
		FullDescription:      Text{Text: cut(pick(m.Checks, title), maxDescription)},
		Help:                 Help{Text: remediation, Markdown: helpMarkdown(id, m, remediation, first.Custom)},
		HelpURI:              helpURIPrefix + url.PathEscape(strings.ToLower(id)),
		DefaultConfiguration: Configuration{Level: lv[0]},
		Properties:           props,
	}, nil
}

// helpMarkdown joins rationale, false positives, remediation and references.
// Without rationale and false positives it points to `secruna rules show`
// after the fix, as examples/scan/scan-result.sarif does, or for a custom
// rule, which that command does not know, to its rule file. The text comes
// from the rule file, never from other scanned content.
func helpMarkdown(id string, m Rule, remediation string, custom bool) string {
	var parts []string

	if m.Rationale != "" {
		parts = append(parts, "**Why.** "+m.Rationale)
	}

	if m.FalsePositives != "" {
		parts = append(parts, "**False positives.** "+m.FalsePositives)
	}

	parts = append(parts, "**Fix.** "+remediation)

	switch {
	case m.Rationale != "" || m.FalsePositives != "":
	case custom:
		parts = append(parts, "The rationale and false-positive notes are in the custom rule file that defines "+id+".")
	default:
		parts = append(parts, "Run `secruna rules show "+id+"` for the rationale and false-positive notes.")
	}

	if len(m.References) > 0 {
		parts = append(parts, "**References.**\n\n- "+strings.Join(m.References, "\n- "))
	}

	return strings.Join(parts, "\n\n")
}

func result(it item, ruleIndex int, items []item, user bool) (Result, error) {
	f := it.f

	lv, ok := levels[f.Severity]
	if !ok {
		return Result{}, ErrSeverity
	}

	if !validFingerprint(f.Fingerprint) {
		return Result{}, ErrFingerprint
	}

	end := f.Location.EndLine
	if end == 0 {
		end = f.Location.StartLine
	}

	var reg *Region
	if f.Location.StartLine > 0 { // a region needs startLine in the OASIS schema
		reg = &Region{
			StartLine: f.Location.StartLine, EndLine: end,
			StartColumn: f.Location.StartColumn, EndColumn: f.Location.EndColumn,
		}
	}

	loc, ok := physical(f.Location.Path, reg, user)
	if !ok {
		return Result{}, ErrPath
	}

	evidence, err := withoutSecretSummaries(f.Evidence)
	if err != nil {
		return Result{}, err
	}

	r := Result{
		RuleID: f.RuleID, RuleIndex: ruleIndex, Level: lv[0],
		Message:          Text{Text: cut(secrets.Redact(f.Title+". "+f.Message), maxMessage)},
		Locations:        []Location{{PhysicalLocation: loc}},
		RelatedLocations: related(f, items, user),
		PartialFingerprints: map[string]string{
			"secrunaFingerprint/v1":   f.Fingerprint,
			"primaryLocationLineHash": f.Fingerprint[7:39] + ":1",
		},
		Properties: ResultProperties{
			Confidence: f.Confidence, ASI: f.ASI, Scope: f.Scope, GitTracked: f.GitTracked,
			SecrunaSeverity: f.Severity, SecuritySeverity: lv[1], Unit: cut(f.Unit, maxValue), FindingID: f.ID,
			Evidence: evidence,
		},
	}

	if r.Properties.ASI == nil {
		r.Properties.ASI = []string{}
	}

	if it.sup != nil {
		r.Suppressions = []Suppression{{Kind: "external", Status: "accepted", Justification: scanned(it.sup.Reason)}}
	}

	return r, nil
}

// related lists related_locations, then the locations of related[] findings
// of the same run, at most 10. A location that is not unit-relative (logical
// in the user run) is left out.
func related(f schema.Finding, items []item, user bool) []Location {
	var out []Location

	push := func(path string, line int, msg string) {
		var reg *Region
		if line > 0 {
			reg = &Region{StartLine: line}
		}

		loc, ok := physical(path, reg, user)
		if len(out) >= maxRelated || !ok {
			return
		}

		out = append(out, Location{ID: len(out) + 1, Message: &Text{Text: scanned(msg)}, PhysicalLocation: loc})
	}

	for _, rl := range f.RelatedLocations {
		msg := "Related location"
		if rl.Label != "" {
			msg += ": " + rl.Label // a label alone ("unprotected") does not name the relation
		}

		push(rl.Path, rl.StartLine, msg)
	}

	for _, rel := range f.Related {
		i := slices.IndexFunc(items, func(it item) bool { return it.f.Fingerprint == rel.Fingerprint })
		if i < 0 {
			continue
		}

		verb := map[string]string{"combined_with": "Combined with", "source_of": "Source of"}[rel.Relation]
		if verb == "" {
			verb = "Related to"
		}

		push(items[i].f.Location.Path, items[i].f.Location.StartLine, verb+" "+rel.RuleID)
	}

	return out
}

// physical places path: unit-relative under %SRCROOT%, or in the user run a
// logical path as a file:// URI without a base. ok is false when path does
// not fit the run.
func physical(path string, reg *Region, user bool) (PhysicalLocation, bool) {
	if user {
		if !logical(path) {
			return PhysicalLocation{}, false
		}

		return PhysicalLocation{ArtifactLocation: ArtifactLocation{URI: "file://" + encodePath(path)}, Region: reg}, true
	}

	if !relative(path) {
		return PhysicalLocation{}, false
	}

	return PhysicalLocation{ArtifactLocation: ArtifactLocation{URI: encodePath(path), URIBaseID: srcRoot}, Region: reg}, true
}

// encodePath cuts path at 512 characters (SEC-14) and percent-encodes each
// segment, including ':' so that a first segment never reads as a scheme: the
// result is an RFC 3986 uri-reference.
func encodePath(path string) string {
	segs := strings.Split(cut(path, maxValue), "/")
	for i, s := range segs {
		segs[i] = strings.ReplaceAll(url.PathEscape(s), ":", "%3A")
	}

	return strings.Join(segs, "/")
}

// logical reports whether path is a logical path outside a unit
// (scan-engine §5.3): it starts with ~/, a variable or /, and has no
// backslash, scheme or parent segment. ~ is left unexpanded.
func logical(path string) bool {
	if !strings.HasPrefix(path, "~/") && !strings.HasPrefix(path, "$") && !strings.HasPrefix(path, "/") {
		return false
	}

	if strings.Contains(path, "\\") || strings.Contains(path, "://") {
		return false
	}

	return !slices.Contains(strings.Split(path, "/"), "..")
}

// relative reports whether path is a non-empty unit-relative path: no drive
// letter, backslash or leading tilde, and no empty, "." or ".." segment (so no
// leading or doubled slash). A ':' elsewhere is a file-name character and is
// percent-encoded by encodePath.
func relative(path string) bool {
	if path == "" || strings.Contains(path, "\\") || strings.HasPrefix(path, "~") {
		return false
	}

	if len(path) >= 2 && path[1] == ':' && ('a' <= path[0]|0x20 && path[0]|0x20 <= 'z') {
		return false
	}

	return !slices.ContainsFunc(strings.Split(path, "/"), func(s string) bool { return s == "" || s == "." || s == ".." })
}

func validFingerprint(fp string) bool {
	hex, ok := strings.CutPrefix(fp, "sha256:")
	if !ok || len(hex) != 64 {
		return false
	}

	return strings.Trim(hex, "0123456789abcdef") == ""
}

func notifications(diags []schema.Diagnostic, unit string, user bool) []Notification {
	out := []Notification{}

	for _, d := range diags {
		if d.Unit != "" && d.Unit != unit {
			continue
		}

		lv := map[string]string{"error": "error", "warning": "warning", "info": "note"}[d.Class]
		if lv == "" {
			lv = "error" // an unknown class is never quieter than an error
		}

		n := Notification{Descriptor: DescriptorRef{ID: d.Code}, Level: lv, Message: Text{Text: scanned(d.Message)}}

		var reg *Region
		if d.Line > 0 {
			reg = &Region{StartLine: d.Line}
		}

		if loc, ok := physical(d.Path, reg, user); ok {
			n.Locations = []Location{{PhysicalLocation: loc}}
		}

		out = append(out, n)
	}

	return out
}

// notAssessed lists the ASI and rule ids not assessed in unit, first
// occurrence first.
func notAssessed(list []schema.NotAssessed, unit string) []string {
	out := []string{}

	for _, n := range list {
		if n.Unit != "" && n.Unit != unit {
			continue
		}

		id := n.ASI
		if id == "" {
			id = n.RuleID
		}

		if id != "" && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}

	return out
}

// withoutSecretSummaries drops every secret summary from the evidence: a
// member named secret_summary and every object that carries prefix4 or
// sha256_8 (scan-engine §5.4 rule 4).
func withoutSecretSummaries(raw json.RawMessage) (json.RawMessage, error) {
	if len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		return nil, nil
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, errors.New("sarif: evidence is not JSON")
	}

	v, _ = clean(v, 0)

	out, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("sarif: encode evidence: %w", err)
	}

	return out, nil
}

// clean returns v, which lies in depth objects and arrays, without secret
// summaries and with every key and string neutralised; keep is false when v
// itself is a secret summary. An object or array beyond maxEvidenceDepth is
// replaced by tooDeep, unread.
func clean(v any, depth int) (any, bool) {
	switch x := v.(type) {
	case map[string]any:
		if _, ok := x["prefix4"]; ok {
			return nil, false
		}

		if _, ok := x["sha256_8"]; ok {
			return nil, false
		}

		if depth >= maxEvidenceDepth {
			return tooDeep, true
		}

		return cleanObject(x, depth), true
	case []any:
		if depth >= maxEvidenceDepth {
			return tooDeep, true
		}

		s := make([]any, 0, len(x))

		for _, e := range x {
			if c, keep := clean(e, depth+1); keep {
				s = append(s, c)
			}
		}

		return s, true
	case string:
		return scanned(x), true
	default:
		return v, true
	}
}

// cleanObject is clean for the members of an object. Keys that are equal once
// neutralised are told apart by " (2)", " (3)" and so on, in the order of the
// original keys, so no member is lost.
func cleanObject(x map[string]any, depth int) map[string]any {
	m := make(map[string]any, len(x))
	count := map[string]int{}

	for _, k := range slices.Sorted(maps.Keys(x)) {
		if k == "secret_summary" {
			continue
		}

		c, keep := clean(x[k], depth+1)
		if !keep {
			continue
		}

		name := scanned(k)
		unique := name

		for _, taken := m[unique]; taken; _, taken = m[unique] {
			count[name]++
			unique = fmt.Sprintf("%s (%d)", name, count[name]+1)
		}

		m[unique] = c
	}

	return m
}

// scanned neutralises one string from scanned content for SARIF (SEC-14,
// scan-engine §5.4 step 3 and §6.7): secrets redacted, then cut at 512
// characters. JSON encoding does the rest.
func scanned(s string) string {
	return cut(secrets.Redact(s), maxValue)
}

// cut shortens s to at most limit characters, ending with a visible
// "…[+N]" where N is the number of characters removed.
func cut(s string, limit int) string {
	total := utf8.RuneCountInString(s)
	if total <= limit {
		return s
	}

	removed := total - limit

	for {
		keep := limit - utf8.RuneCountInString(fmt.Sprintf("…[+%d]", removed))
		if total-keep == removed {
			return string([]rune(s)[:keep]) + fmt.Sprintf("…[+%d]", removed)
		}

		removed = total - keep
	}
}

// pascal derives a PascalCase identifier from a title.
func pascal(title string) string {
	var sb strings.Builder

	for _, w := range strings.FieldsFunc(title, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		r, n := utf8.DecodeRuneInString(w)
		sb.WriteRune(unicode.ToUpper(r))
		sb.WriteString(w[n:])
	}

	return sb.String()
}
