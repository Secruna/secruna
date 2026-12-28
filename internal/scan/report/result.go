// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/pkg/schema"
)

// Tool describes the binary and its rules (tool in scan-engine §5.2).
type Tool struct {
	Version      string // semantic version of the binary
	RulesVersion string // YYYY.MM or YYYY.MM.N
	RulesCount   int
	Feed         Feed
}

// Feed describes the known-bad feed in use (tool.feed).
type Feed struct {
	Version     int
	PublishedAt string // timestamp of conventions, e.g. 2026-11-01T00:00:00.000Z
	Source      string // embedded or updated
	Entries     int
	Stale       *bool // tool.feed.stale; nil when the staleness was not evaluated (no stale member)
}

// Run describes the run (run in scan-engine §5.2). The caller supplies
// every value; nothing here reads a clock or the host. Finish adds the
// timestamps. Roots and Host are omitted when Deterministic is set.
type Run struct {
	Scope            string // repo, user, all
	Mode             string // local, staged, github
	Deterministic    bool
	NetworkUsed      bool
	Complete         bool
	FilesExamined    int
	FailOn           string // critical, high, medium, low, none
	ExitCode         int
	OS               string // darwin, linux, windows; omitted when empty
	Flags            []string
	IncompleteReason string // required when Complete is false
	NetworkHosts     []string
	Executed         []string // programs executed, e.g. "claude --version"
	Roots            []string // absolute PATH roots
	Host             string
}

// Unit is one scanned unit (units[], scan-engine §2.1).
type Unit struct {
	ID            string
	Kind          string // repository or user
	FilesExamined int
	GitIndex      string // read, absent, unreadable, not_applicable; omitted when empty
	Root          string // absolute root; omitted when Deterministic is set
}

// Input is what the slice hands to the result assembly. The order of every
// list is irrelevant: Assemble sorts them (scan-engine §5.7).
type Input struct {
	Tool        Tool
	Run         Run
	Units       []Unit
	Findings    []schema.Finding
	Diagnostics []schema.Diagnostic
	NotAssessed []schema.NotAssessed
	Rules       []RuleInfo   // the rules of the version, for coverage
	Nodes       []model.Node // model nodes, for the inventory
	ConfigFiles []ConfigFile // configuration files found, for the inventory
	ConfigRoots []ConfigRoot
	Paths       PathMap // host roots for logical paths (scan-engine §5.3)
	Hidden      int     // findings omitted by --min-severity
	// Suppressed are the findings hidden by a suppression with the entry
	// that matched (scan-engine §7.1 item 6); they are not in Findings.
	Suppressed []schema.Suppressed
}

// ErrInvalid is returned when the input cannot be assembled into a valid
// result. Its text never carries a value of the input.
var ErrInvalid = errors.New("report: invalid result input")

// severityRank orders severities, critical first; ok is false for an
// unknown severity.
func severityRank(s string) (rank int, ok bool) {
	i := slices.Index([]string{"critical", "high", "medium", "low", "info"}, s)

	return i, i >= 0
}

func knownConfidence(c string) bool { return c == "high" || c == "medium" || c == "low" }

// asiCount is the number of ASI categories, ASI01 to ASI10.
const asiCount = 10

// emptyBaselined is the baselined member of a run without a baseline; the
// caller replaces it when a baseline was applied.
const emptyBaselined = `{"count":0}`

type toolJSON struct {
	Name         string   `json:"name"`
	Version      string   `json:"version"`
	RulesVersion string   `json:"rules_version"`
	RulesCount   int      `json:"rules_count"`
	Feed         feedJSON `json:"feed"`
}

type feedJSON struct {
	FeedVersion int    `json:"feed_version"`
	PublishedAt string `json:"published_at"`
	Source      string `json:"source"`
	Entries     int    `json:"entries"`
	Stale       *bool  `json:"stale,omitempty"`
}

type runJSON struct {
	Scope            string   `json:"scope"`
	Mode             string   `json:"mode"`
	Deterministic    bool     `json:"deterministic"`
	NetworkUsed      bool     `json:"network_used"`
	Complete         bool     `json:"complete"`
	Units            int      `json:"units"`
	FilesExamined    int      `json:"files_examined"`
	FailOn           string   `json:"fail_on"`
	ExitCode         int      `json:"exit_code"`
	OS               string   `json:"os,omitempty"`
	Flags            []string `json:"flags"`
	IncompleteReason string   `json:"incomplete_reason,omitempty"`
	NetworkHosts     []string `json:"network_hosts"`
	Executed         []string `json:"executed"`
	Roots            []string `json:"roots,omitempty"`
	Host             string   `json:"host,omitempty"`
}

type unitJSON struct {
	ID            string `json:"id"`
	Kind          string `json:"kind"`
	FilesExamined int    `json:"files_examined"`
	GitIndex      string `json:"git_index,omitempty"`
	Root          string `json:"root,omitempty"`
}

type summaryJSON struct {
	Total        int            `json:"total"`
	BySeverity   map[string]int `json:"by_severity"`
	ByConfidence map[string]int `json:"by_confidence"`
	Suppressed   int            `json:"suppressed"`
	Baselined    int            `json:"baselined"`
	FailOnCount  int            `json:"fail_on_count"`
	Hidden       int            `json:"hidden"`
	TopRules     []topRuleJSON  `json:"top_rules"`
}

type topRuleJSON struct {
	RuleID string `json:"rule_id"`
	Count  int    `json:"count"`
}

// Assemble builds the result secruna.scan/v1 from in (scan-engine §5.2,
// §5.3, §5.6, §5.7). It fails closed: a finding with an unknown severity or
// confidence, a repeated finding id or unit id, an incomplete run without a
// reason, a path with no logical form, or a host root left anywhere outside
// run.roots, units[].root and run.host (but see PathMap.KeepProject) is an
// error and no result. The schema itself is checked by RenderJSON.
func Assemble(in Input) (schema.Result, error) {
	in, err := logicalise(in)
	if err != nil {
		return schema.Result{}, err
	}

	if err := validateRun(in.Run); err != nil {
		return schema.Result{}, err
	}

	findings, err := sortedFindings(in.Findings)
	if err != nil {
		return schema.Result{}, err
	}

	units, err := sortedUnits(in.Units)
	if err != nil {
		return schema.Result{}, err
	}

	inv, skipped, unknownJobs := buildInventory(in.ConfigFiles, in.Nodes, in.ConfigRoots)
	hosts := in.Paths.roots()
	in.scrubMCP(inv.MCPServers)

	diags := slices.Clone(in.Diagnostics)
	for _, sk := range skipped {
		diags = append(diags, schema.Diagnostic{
			Code: "mcp_entry_unidentified", Class: "warning", Unit: sk.Unit, Path: sk.Path,
			Message: "an MCP server entry has no launch identity and is not in the inventory",
		})
	}

	for _, j := range unknownJobs {
		diags = append(diags, schema.Diagnostic{
			Code: "workflow_agent_unknown", Class: "warning", Unit: j.unit, Path: j.file,
			Key:     hosts.scrubKey("/jobs/" + strings.ReplaceAll(strings.ReplaceAll(j.job, "~", "~0"), "/", "~1")),
			Message: "it is not known whether every step of this workflow job runs an agent; the inventory may lack one",
		})
	}

	if diags == nil {
		diags = []schema.Diagnostic{}
	}

	slices.SortFunc(diags, compareDiagnostic)

	notAssessed := slices.Clone(in.NotAssessed)
	if notAssessed == nil {
		notAssessed = []schema.NotAssessed{}
	}

	slices.SortFunc(notAssessed, compareNotAssessed)

	unitIDs := make([]string, 0, len(units))
	for _, u := range units {
		unitIDs = append(unitIDs, u.ID)
	}

	suppressed := slices.Clone(in.Suppressed)
	if suppressed == nil {
		suppressed = []schema.Suppressed{}
	}

	slices.SortStableFunc(suppressed, func(a, b schema.Suppressed) int { return compareFinding(a.Finding, b.Finding) })

	res := schema.Result{
		Schema:      "secruna.scan/v1",
		Findings:    findings,
		Suppressed:  suppressed,
		Baselined:   json.RawMessage(emptyBaselined),
		NotAssessed: notAssessed,
		Diagnostics: diags,
	}

	// The host roots are written last, after the check that no other member
	// carries one (scan-engine §5.3).
	r := run(in.Run, len(units))
	roots, host := r.Roots, r.Host
	r.Roots, r.Host = nil, ""
	unitRoots := make([]string, len(units))

	for i := range units {
		unitRoots[i], units[i].Root = units[i].Root, ""
	}

	m := members{tool: tool(in.Tool), run: r, units: units, inventory: inv, summary: summary(findings, in.Hidden)}
	m.summary.Suppressed = len(suppressed)
	m.coverage = Coverage(CoverageInput{
		Version: in.Tool.Version, Rules: in.Rules, Findings: findings, NotAssessed: notAssessed,
		Units: unitIDs, Complete: in.Run.Complete,
	})

	if err := m.encode(&res); err != nil {
		return schema.Result{}, err
	}

	// Names, commands and package coordinates of the inventory come from
	// scanned files and may name a host path; under KeepProject only the MCP
	// servers of files other than project ones are (scrubMCP).
	inventory := res.Inventory
	if !in.Paths.KeepProject {
		var err error
		if inventory, err = rewriteJSONStrings(res.Inventory, hosts.scrubMember); err != nil {
			return schema.Result{}, err
		}
	}

	res.Inventory = inventory

	if all, err := json.Marshal(res); err != nil || !in.Paths.KeepProject && in.Paths.leaks(all) {
		return schema.Result{}, fmt.Errorf("%w: a host path remains outside run.roots, units[].root and run.host", ErrInvalid)
	}

	if !in.Run.Deterministic {
		m.run.Roots, m.run.Host = roots, host
		for i := range units {
			units[i].Root = unitRoots[i]
		}
	}

	if err := m.encode(&res); err != nil {
		return schema.Result{}, err
	}

	res.Inventory = inventory

	return res, nil
}

// members are the members of the result held as raw JSON.
type members struct {
	tool      toolJSON
	run       runJSON
	units     []unitJSON
	inventory inventoryJSON
	coverage  map[string]CoverageEntry
	summary   summaryJSON
}

func (m members) encode(res *schema.Result) error {
	parts := []struct {
		dst *json.RawMessage
		v   any
	}{
		{&res.Tool, m.tool},
		{&res.Run, m.run},
		{&res.Units, m.units},
		{&res.Inventory, m.inventory},
		{&res.Coverage, m.coverage},
		{&res.Summary, m.summary},
	}
	for _, p := range parts {
		b, err := json.Marshal(p.v)
		if err != nil {
			return fmt.Errorf("%w: encode member: %w", ErrInvalid, err)
		}

		*p.dst = b
	}

	return nil
}

// keepsText reports whether the text of a record is kept as written: that of
// a project file under PathMap.KeepProject. A diagnostic or gap has no scope
// (""); it is kept when its unit is a repository.
func (in Input) keepsText(unit, scope string) bool {
	if !in.Paths.KeepProject || scope != "" && scope != string(model.ScopeProject) {
		return false
	}

	return slices.ContainsFunc(in.Units, func(u Unit) bool { return u.ID == unit && u.Kind == "repository" })
}

// logicalise returns in with every path in its logical form and every host
// root in free text replaced (scan-engine §5.3). The caller's slices are
// not changed.
func logicalise(in Input) (Input, error) {
	pm, hosts := in.Paths, in.Paths.roots()

	var errs []error

	conv := func(p *string, optional bool) {
		if optional && *p == "" {
			return
		}

		s, err := pm.Logical(*p)
		errs = append(errs, err)
		*p = s
	}

	finding := func(f *schema.Finding) {
		keep := in.keepsText(f.Unit, f.Scope)
		conv(&f.Location.Path, false)

		f.RelatedLocations = slices.Clone(f.RelatedLocations)
		for j := range f.RelatedLocations {
			conv(&f.RelatedLocations[j].Path, false)
			if !keep {
				r := &f.RelatedLocations[j]
				r.Key, r.Label = hosts.scrubKey(r.Key), hosts.scrub(r.Label)
			}
		}

		if keep {
			return
		}

		f.Location.Key = hosts.scrubKey(f.Location.Key)
		f.Title, f.Message = hosts.scrub(f.Title), hosts.scrub(f.Message)
		f.Remediation, f.References = hosts.scrub(f.Remediation), slices.Clone(f.References)
		for j, r := range f.References {
			f.References[j] = hosts.scrub(r)
		}

		if len(f.Evidence) > 0 {
			var err error
			f.Evidence, err = rewriteJSONStrings(f.Evidence, hosts.scrubMember)
			errs = append(errs, err)
		}
	}

	in.Findings = slices.Clone(in.Findings)
	for i := range in.Findings {
		finding(&in.Findings[i])
	}

	in.Suppressed = slices.Clone(in.Suppressed)
	for i := range in.Suppressed {
		s := &in.Suppressed[i]
		finding(&s.Finding)
		// The reason and the path glob are the user's own text; the source
		// may be a file outside the unit.
		s.Suppression.Reason, s.Suppression.Path = hosts.scrub(s.Suppression.Reason), hosts.scrub(s.Suppression.Path)
		s.Suppression.Source = hosts.scrub(s.Suppression.Source)
	}

	in.Diagnostics = slices.Clone(in.Diagnostics)
	for i := range in.Diagnostics {
		d := &in.Diagnostics[i]
		conv(&d.Path, true)
		if !in.keepsText(d.Unit, "") {
			d.Key, d.Message = hosts.scrubKey(d.Key), hosts.scrub(d.Message)
		}
	}

	in.NotAssessed = slices.Clone(in.NotAssessed)
	for i := range in.NotAssessed {
		n := &in.NotAssessed[i]
		conv(&n.Path, true)
		if !in.keepsText(n.Unit, "") {
			n.Detail = hosts.scrub(n.Detail)
		}
	}

	in.Run.Executed = slices.Clone(in.Run.Executed)
	for i, x := range in.Run.Executed {
		in.Run.Executed[i] = hosts.scrub(x)
	}

	in.Nodes = slices.Clone(in.Nodes)
	for i := range in.Nodes {
		conv(&in.Nodes[i].File, false)
	}

	in.ConfigFiles = slices.Clone(in.ConfigFiles)
	for i := range in.ConfigFiles {
		conv(&in.ConfigFiles[i].Path, false)
	}

	in.ConfigRoots = slices.Clone(in.ConfigRoots)
	for i := range in.ConfigRoots {
		conv(&in.ConfigRoots[i].Root, false)
	}

	return in, errors.Join(errs...)
}

func tool(t Tool) toolJSON {
	return toolJSON{
		Name: "secruna", Version: t.Version, RulesVersion: t.RulesVersion, RulesCount: t.RulesCount,
		Feed: feedJSON{FeedVersion: t.Feed.Version, PublishedAt: t.Feed.PublishedAt, Source: t.Feed.Source, Entries: t.Feed.Entries, Stale: t.Feed.Stale},
	}
}

func run(r Run, units int) runJSON {
	return runJSON{
		Scope: r.Scope, Mode: r.Mode, Deterministic: r.Deterministic, NetworkUsed: r.NetworkUsed,
		Complete: r.Complete, Units: units, FilesExamined: r.FilesExamined, FailOn: r.FailOn,
		ExitCode: r.ExitCode, OS: r.OS, Flags: nonNil(r.Flags), IncompleteReason: r.IncompleteReason,
		NetworkHosts: nonNil(r.NetworkHosts), Executed: nonNil(r.Executed), Roots: r.Roots, Host: r.Host,
	}
}

func validateRun(r Run) error {
	if r.Complete && r.IncompleteReason != "" || !r.Complete && strings.TrimSpace(r.IncompleteReason) == "" {
		return fmt.Errorf("%w: inconsistent completion facts", ErrInvalid)
	}
	blank := func(s string) bool { return strings.TrimSpace(s) == "" }
	if r.NetworkUsed != (len(r.NetworkHosts) > 0) || slices.ContainsFunc(r.NetworkHosts, blank) {
		return fmt.Errorf("%w: inconsistent network facts", ErrInvalid)
	}
	enabled := func(flag string) bool {
		return slices.Contains(r.Flags, flag) || slices.Contains(r.Flags, flag+"=true")
	}
	if slices.ContainsFunc(r.Executed, blank) || len(r.Executed) > 0 && !enabled("--detect-versions") && !enabled("--allow-exec") {
		return fmt.Errorf("%w: execution without an enabling flag", ErrInvalid)
	}
	return nil
}

// nonNil returns a copy of s that encodes as [] when s is empty.
func nonNil(s []string) []string { return append([]string{}, s...) }

// sortedFindings checks and sorts the findings: severity (critical first),
// unit, location.path in byte order, start_line, rule id, fingerprint, and
// the id last so that the order is total.
func sortedFindings(in []schema.Finding) ([]schema.Finding, error) {
	out := slices.Clone(in)
	if out == nil {
		out = []schema.Finding{}
	}

	ids := make(map[string]bool, len(out))

	for i, f := range out {
		if _, ok := severityRank(f.Severity); !ok {
			return nil, fmt.Errorf("%w: finding %d has an unknown severity", ErrInvalid, i)
		}

		if !knownConfidence(f.Confidence) {
			return nil, fmt.Errorf("%w: finding %d has an unknown confidence", ErrInvalid, i)
		}

		if ids[f.ID] {
			return nil, fmt.Errorf("%w: finding %d repeats a finding id", ErrInvalid, i)
		}

		ids[f.ID] = true
	}

	slices.SortFunc(out, compareFinding)

	return out, nil
}

// compareFinding is the finding order of the result.
func compareFinding(a, b schema.Finding) int {
	ra, _ := severityRank(a.Severity)
	rb, _ := severityRank(b.Severity)

	return cmp.Or(
		cmp.Compare(ra, rb),
		strings.Compare(a.Unit, b.Unit),
		strings.Compare(a.Location.Path, b.Location.Path),
		cmp.Compare(a.Location.StartLine, b.Location.StartLine),
		strings.Compare(a.RuleID, b.RuleID),
		strings.Compare(a.Fingerprint, b.Fingerprint),
		strings.Compare(a.ID, b.ID),
	)
}

func sortedUnits(in []Unit) ([]unitJSON, error) {
	out := make([]unitJSON, 0, len(in))
	for _, u := range in {
		out = append(out, unitJSON(u))
	}

	slices.SortFunc(out, func(a, b unitJSON) int { return strings.Compare(a.ID, b.ID) })

	for i := 1; i < len(out); i++ {
		if out[i].ID == out[i-1].ID {
			return nil, fmt.Errorf("%w: unit id repeated", ErrInvalid)
		}
	}

	return out, nil
}

// compareDiagnostic orders by (unit, path, line, code) and then by every
// other member, so that equal keys still give one order.
func compareDiagnostic(a, b schema.Diagnostic) int {
	return cmp.Or(
		strings.Compare(a.Unit, b.Unit),
		strings.Compare(a.Path, b.Path),
		cmp.Compare(a.Line, b.Line),
		strings.Compare(a.Code, b.Code),
		cmp.Compare(a.Column, b.Column),
		strings.Compare(a.Class, b.Class),
		strings.Compare(a.Key, b.Key),
		strings.Compare(a.RuleID, b.RuleID),
		strings.Compare(a.Message, b.Message),
	)
}

// compareNotAssessed orders by (rule id, asi, unit, path, reason), then detail.
func compareNotAssessed(a, b schema.NotAssessed) int {
	return cmp.Or(
		strings.Compare(a.RuleID, b.RuleID),
		strings.Compare(a.ASI, b.ASI),
		strings.Compare(a.Unit, b.Unit),
		strings.Compare(a.Path, b.Path),
		strings.Compare(a.Reason, b.Reason),
		strings.Compare(a.Detail, b.Detail),
	)
}

// summary counts the reported findings (scan-engine §5.6). Every finding
// handed to the renderer is reported; Assemble sets the suppressed count and
// the caller the baselined one; hidden is the caller's count of findings
// below --min-severity.
// top_rules lists the five most frequent rule ids, ties by rule id.
func summary(findings []schema.Finding, hidden int) summaryJSON {
	s := summaryJSON{
		Total:        len(findings),
		BySeverity:   map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
		ByConfidence: map[string]int{"high": 0, "medium": 0, "low": 0},
		Hidden:       hidden,
		TopRules:     []topRuleJSON{},
	}

	byRule := map[string]int{}

	for _, f := range findings {
		s.BySeverity[f.Severity]++
		s.ByConfidence[f.Confidence]++
		byRule[f.RuleID]++

		if f.CountsForFailOn != nil && *f.CountsForFailOn {
			s.FailOnCount++
		}
	}

	for id, n := range byRule {
		s.TopRules = append(s.TopRules, topRuleJSON{RuleID: id, Count: n})
	}

	slices.SortFunc(s.TopRules, func(a, b topRuleJSON) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), strings.Compare(a.RuleID, b.RuleID))
	})

	s.TopRules = s.TopRules[:min(len(s.TopRules), 5)]

	return s
}
