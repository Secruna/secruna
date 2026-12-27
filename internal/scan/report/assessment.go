// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"cmp"
	_ "embed" // the assessment template
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"text/template"

	"github.com/secruna/secruna/pkg/schema"
)

//go:embed templates/assessment.md.tmpl
var assessmentTemplate string

// topRulesLimit is the length of the top-rules list (scan-engine §6.4).
const topRulesLimit = 5

// assessmentCounts are findings by severity (schema $defs/severity_counts).
type assessmentCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

func (c *assessmentCounts) add(severity string) bool {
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
		return false
	}

	return true
}

type assessmentRule struct {
	RuleID string `json:"rule_id"`
	Count  int    `json:"count"`
	Units  int    `json:"units"`
}

type assessmentClient struct {
	Client string `json:"client"`
	Units  int    `json:"units"`
}

type assessmentMCP struct {
	LaunchID string `json:"launch_id"`
	Name     string `json:"name"`
	Units    int    `json:"units"`
	Pinned   *bool  `json:"pinned"`
}

type assessmentOrg struct {
	Units      int                `json:"units"`
	BySeverity assessmentCounts   `json:"by_severity"`
	TopRules   []assessmentRule   `json:"top_rules"`
	Clients    []assessmentClient `json:"clients"`
	MCPServers []assessmentMCP    `json:"mcp_servers_by_frequency"`
}

type assessmentUnit struct {
	Unit                string           `json:"unit"`
	BySeverity          assessmentCounts `json:"by_severity"`
	Clients             []string         `json:"clients"`
	MCPServers          int              `json:"mcp_servers"`
	WorkflowsWithAgents int              `json:"workflows_with_agents"`
}

// assessmentJSON is the member assessment of secruna.scan/v1 (FR-1.19).
type assessmentJSON struct {
	Organisation assessmentOrg    `json:"organisation"`
	PerUnit      []assessmentUnit `json:"per_unit"`
}

// set is a set of strings with a deterministic listing.
type set map[string]bool

func (s set) sorted() []string { return slices.Sorted(maps.Keys(s)) }

// Assessment computes the roll-up of --report assessment (scan-engine
// §6.4) from res: the reported findings only (suppressed and baselined
// findings are not in res.Findings), the units and the inventory. A unit
// that only a finding or the inventory names has its row too. The top
// rules are ordered by their count of findings, as summary.top_rules is,
// not by the units affected; clients and MCP servers by units; all
// descending, then by key. per_unit is ordered by critical, high, medium
// and low descending, then unit id. A finding with an unknown severity, or
// a units or inventory member that does not decode, is ErrInvalid and no
// roll-up.
func Assessment(res schema.Result) (json.RawMessage, error) {
	var units []unitJSON
	if bytes.Equal(bytes.TrimSpace(res.Units), []byte("null")) || json.Unmarshal(res.Units, &units) != nil {
		return nil, fmt.Errorf("%w: assessment: member units does not decode", ErrInvalid)
	}

	var inv inventoryJSON
	if bytes.Equal(bytes.TrimSpace(res.Inventory), []byte("null")) || json.Unmarshal(res.Inventory, &inv) != nil {
		return nil, fmt.Errorf("%w: assessment: member inventory does not decode", ErrInvalid)
	}

	per := map[string]*assessmentUnit{}
	unitsOf := map[string]set{} // unit ids, for rules, clients and launch ids
	row := func(id string) *assessmentUnit {
		if per[id] == nil {
			per[id] = &assessmentUnit{Unit: id, Clients: []string{}}
		}

		return per[id]
	}
	mark := func(key, unit string) {
		if unitsOf[key] == nil {
			unitsOf[key] = set{}
		}

		unitsOf[key][unit] = true
	}

	for _, u := range units {
		row(u.ID)
	}

	a := assessmentJSON{PerUnit: []assessmentUnit{}}

	ruleCount := map[string]int{}

	for i, f := range res.Findings {
		if !a.Organisation.BySeverity.add(f.Severity) || !row(f.Unit).BySeverity.add(f.Severity) {
			return nil, fmt.Errorf("%w: assessment: finding %d has an unknown severity", ErrInvalid, i)
		}

		ruleCount[f.RuleID]++
		mark("rule\x00"+f.RuleID, f.Unit)
	}

	for id, n := range ruleCount {
		a.Organisation.TopRules = append(a.Organisation.TopRules, assessmentRule{RuleID: id, Count: n, Units: len(unitsOf["rule\x00"+id])})
	}

	slices.SortFunc(a.Organisation.TopRules, func(x, y assessmentRule) int {
		return cmp.Or(cmp.Compare(y.Count, x.Count), strings.Compare(x.RuleID, y.RuleID))
	})
	a.Organisation.TopRules = append([]assessmentRule{}, a.Organisation.TopRules[:min(len(a.Organisation.TopRules), topRulesLimit)]...)

	clientUnits := set{}

	for _, c := range inv.Clients {
		row(c.Unit)

		clientUnits[c.Client] = true
		mark("client\x00"+c.Client, c.Unit)
		mark("unit-client\x00"+c.Unit, c.Client)
	}

	a.Organisation.Clients = []assessmentClient{}
	for _, c := range clientUnits.sorted() {
		a.Organisation.Clients = append(a.Organisation.Clients, assessmentClient{Client: c, Units: len(unitsOf["client\x00"+c])})
	}

	slices.SortStableFunc(a.Organisation.Clients, func(x, y assessmentClient) int { return cmp.Compare(y.Units, x.Units) })

	for _, s := range inv.MCPServers {
		row(s.Unit)
	}

	a.Organisation.MCPServers = mcpByFrequency(inv.MCPServers, mark, unitsOf)

	for _, w := range inv.Workflows {
		row(w.Unit).WorkflowsWithAgents++
	}

	for id, u := range per {
		u.Clients = append(u.Clients, unitsOf["unit-client\x00"+id].sorted()...)
		u.MCPServers = len(unitsOf["unit-mcp\x00"+id])
		a.PerUnit = append(a.PerUnit, *u)
	}

	a.Organisation.Units = len(per)
	slices.SortFunc(a.PerUnit, func(x, y assessmentUnit) int {
		p, q := x.BySeverity, y.BySeverity

		return cmp.Or(cmp.Compare(q.Critical, p.Critical), cmp.Compare(q.High, p.High), cmp.Compare(q.Medium, p.Medium),
			cmp.Compare(q.Low, p.Low), strings.Compare(x.Unit, y.Unit))
	})

	raw, err := json.Marshal(a)
	if err != nil {
		return nil, fmt.Errorf("%w: assessment: encode: %w", ErrInvalid, err)
	}

	return raw, nil
}

// mcpByFrequency groups the MCP inventory by launch_id: the number of
// units, the most common name (ties to the smaller name) and the pinned
// flag, null unless every record agrees on a known value.
func mcpByFrequency(servers []MCPServerRecord, mark func(key, unit string), unitsOf map[string]set) []assessmentMCP {
	names := map[string]map[string]int{}
	pinned := map[string]*bool{}
	unknownPin := set{}

	for _, s := range servers {
		if s.LaunchID == "" {
			continue // no identity: listed as a diagnostic by the inventory, never merged
		}

		mark("mcp\x00"+s.LaunchID, s.Unit)
		mark("unit-mcp\x00"+s.Unit, s.LaunchID)

		if names[s.LaunchID] == nil {
			names[s.LaunchID] = map[string]int{}
		}

		names[s.LaunchID][s.Name]++

		switch p, seen := pinned[s.LaunchID]; {
		case s.Pinned == nil, seen && p != nil && *p != *s.Pinned:
			unknownPin[s.LaunchID] = true
		case !seen:
			pinned[s.LaunchID] = s.Pinned
		}
	}

	out := []assessmentMCP{}

	for id, ns := range names {
		e := assessmentMCP{LaunchID: id, Units: len(unitsOf["mcp\x00"+id])}
		most := 0

		for _, n := range slices.Sorted(maps.Keys(ns)) {
			if ns[n] > most {
				e.Name, most = n, ns[n]
			}
		}

		if !unknownPin[id] {
			e.Pinned = pinned[id]
		}

		out = append(out, e)
	}

	slices.SortFunc(out, func(x, y assessmentMCP) int {
		return cmp.Or(cmp.Compare(y.Units, x.Units), strings.Compare(x.LaunchID, y.LaunchID))
	})

	return out
}

// assessmentView is what assessment.md.tmpl lays out; every string is
// escaped for Markdown or is fixed text of this file.
type assessmentView struct {
	Count                           string
	Severities                      [][]string
	TopRules, Clients, MCP, PerUnit mdTable
}

// RenderMarkdownWithAssessment is RenderMarkdown with the sections
// "Organisation summary" and "Per-repository table" of the assessment
// member placed before Findings (scan-engine §6.2, §6.4). Without the
// member it is RenderMarkdown. An assessment member that does not decode is
// ErrInvalid and no output.
func RenderMarkdownWithAssessment(res schema.Result, opts MarkdownOptions) ([]byte, error) {
	out, err := RenderMarkdown(res, opts)
	if err != nil || len(res.Assessment) == 0 {
		return out, err
	}

	var a assessmentJSON
	if json.Unmarshal(res.Assessment, &a) != nil {
		return nil, fmt.Errorf("%w: markdown: member assessment does not decode", ErrInvalid)
	}

	tmpl, err := template.New("assessment.md").Funcs(template.FuncMap{
		"row":       func(cells []string) string { return "| " + strings.Join(cells, " | ") + " |" },
		"delimiter": func(cells []string) string { return "|" + strings.Repeat("---|", len(cells)) },
	}).Parse(assessmentTemplate)
	if err != nil {
		return nil, fmt.Errorf("%w: markdown: assessment template: %w", ErrInvalid, err)
	}

	var sections bytes.Buffer
	if err := tmpl.Execute(&sections, assessmentMarkdown(a)); err != nil {
		return nil, fmt.Errorf("%w: markdown: assessment template: %w", ErrInvalid, err)
	}

	return insertBeforeFindings(out, sections.Bytes())
}

// findingsHeading is the Findings heading of report.md.tmpl, which the
// template emits whether or not there are findings.
const findingsHeading = "\n## Findings\n"

// insertBeforeFindings places sections before the Findings heading of
// the report out. The heading must occur exactly once: the split does not
// rely on how markdown.go escapes the values above it, and a second
// occurrence (a value that reached the output as a heading) or none is
// ErrInvalid and no output.
func insertBeforeFindings(out, sections []byte) ([]byte, error) {
	if n := bytes.Count(out, []byte(findingsHeading)); n != 1 {
		return nil, fmt.Errorf("%w: markdown: %d Findings headings, want 1", ErrInvalid, n)
	}

	before, after, _ := bytes.Cut(out, []byte(findingsHeading))

	return slices.Concat(before, []byte("\n"), sections, []byte(findingsHeading), after), nil
}

func assessmentMarkdown(a assessmentJSON) assessmentView {
	itoa := strconv.Itoa
	o := a.Organisation
	v := assessmentView{
		Count: plural(o.Units, "unit was", "units were") + " assessed.",
		Severities: [][]string{
			{"critical", itoa(o.BySeverity.Critical)},
			{"high", itoa(o.BySeverity.High)},
			{"medium", itoa(o.BySeverity.Medium)},
			{"low", itoa(o.BySeverity.Low)},
			{"info", itoa(o.BySeverity.Info)},
		},
		TopRules: mdTable{Header: []string{"Rule", "Findings", "Units"}, Empty: "No finding was reported."},
		Clients:  mdTable{Header: []string{"Client", "Units"}, Empty: "No agent client was found."},
		MCP:      mdTable{Header: []string{"Identity", "Name", "Units", "Pinned"}, Empty: "No MCP server was found."},
		PerUnit: mdTable{
			Header: []string{"Unit", "Critical", "High", "Medium", "Low", "Info", "Clients", "MCP servers", "Workflows with agents"},
			Empty:  "No unit was scanned.",
		},
	}

	for _, r := range o.TopRules {
		v.TopRules.Rows = append(v.TopRules.Rows, []string{cell(r.RuleID), itoa(r.Count), itoa(r.Units)})
	}

	for _, c := range o.Clients {
		v.Clients.Rows = append(v.Clients.Rows, []string{mdClient(c.Client), itoa(c.Units)})
	}

	for _, s := range o.MCPServers {
		// The cells are those of the inventory table, so that a server reads
		// the same in both.
		t := mdMCP([]MCPServerRecord{{Name: s.Name, LaunchID: s.LaunchID, Pinned: s.Pinned}})
		of := func(column string) string { return t.Rows[0][slices.Index(t.Header, column)] }

		v.MCP.Rows = append(v.MCP.Rows, []string{of("Identity"), of("Name"), itoa(s.Units), of("Pinned")})
	}

	for _, u := range a.PerUnit {
		clients := make([]string, 0, len(u.Clients))
		for _, c := range u.Clients {
			clients = append(clients, mdClient(c))
		}

		c := u.BySeverity
		v.PerUnit.Rows = append(v.PerUnit.Rows, []string{
			cell(u.Unit), itoa(c.Critical), itoa(c.High), itoa(c.Medium), itoa(c.Low), itoa(c.Info),
			cmp.Or(strings.Join(clients, ", "), "—"), itoa(u.MCPServers), itoa(u.WorkflowsWithAgents),
		})
	}

	return v
}
