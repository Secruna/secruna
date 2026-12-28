// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"cmp"
	_ "embed" // the HTML template
	"encoding/json"
	"fmt"
	"html/template"
	"slices"
	"strconv"
	"strings"

	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

//go:embed html/report.html.tmpl
var htmlTemplate string

type htmlBar struct {
	Severity                       string
	Count, Y, TextY, Width, CountX int
}

type htmlChart struct {
	Height int
	Bars   []htmlBar
}

type htmlFinding struct{ Severity, RuleID, Title, Where, Message, Evidence, Fix, ASI string }

type htmlUnit struct {
	ID, Kind, Files string
	Servers         [][]string
	Findings        []htmlFinding
}

type htmlASI struct{ ID, Name, Status, Class, Detail string }

type htmlNotAssessed struct {
	Fixed        []string
	ASI, Scopes  string
	Rows, Unread [][]string
}

// htmlView is what report.html.tmpl lays out. Every string from the result has passed the
// terminal rule (scan-engine §6.7); html/template escapes it for its context when it is written.
type htmlView struct {
	Version, Rules, Scope, Examined, Total, Exit string
	Times                                        []string
	Chart                                        htmlChart
	Units                                        []htmlUnit
	Grid                                         []htmlASI
	NotAssessed                                  htmlNotAssessed
	Limits                                       []string
}

// RenderHTML renders res as one self-contained HTML page (FR-2.11): inline CSS and SVG only, no
// script and nothing fetched, a Content-Security-Policy that forbids any other source, and a print
// stylesheet for A4. The sections are the summary, one section per unit with its findings by
// severity, the OWASP Agentic Top 10 grid, "Not assessed" and "Limits of this assessment". The
// output depends on res only. An upload projection is ErrUploadProjection; a result whose members
// do not decode, or a finding with an unknown severity, is ErrInvalid and no output. Text that looks
// like a secret only once its character references are decoded is ErrLateRedaction and no output:
// SafeWriter, which the caller must pass the bytes through, would not see it.
func RenderHTML(res schema.Result) ([]byte, error) {
	var run struct {
		Projection string `json:"projection"`
		StartedAt  string `json:"started_at"`
		FinishedAt string `json:"finished_at"`
	}
	if json.Unmarshal(res.Run, &run) != nil {
		return nil, fmt.Errorf("%w: html: member run does not decode", ErrInvalid)
	}
	if run.Projection == "upload" {
		return nil, ErrUploadProjection
	}
	d, err := decodeTableData(res)
	if err != nil {
		return nil, err
	}
	units, err := htmlUnits(d, res.Findings)
	if err != nil {
		return nil, err
	}
	rows, _ := pdfASI(d.coverage, d.tool.Version)
	grid, asi := htmlGrid(d, res.NotAssessed, rows)
	na := pdfNotAssessed(d, res, asi)
	v := htmlView{
		Version: text(d.tool.Version), Scope: text(d.run.Scope),
		Rules: text(d.tool.RulesVersion) + " (" + plural(d.tool.RulesCount, "rule", "rules") + ")",
		Examined: fmt.Sprintf("Secruna examined the agent, MCP and workflow configuration of %s and read %s.",
			plural(len(d.units), "unit", "units"), plural(d.run.FilesExamined, "file", "files")),
		Total: plural(d.summary.Total, "finding", "findings") + " reported", Exit: exitLine(d.run),
		Chart: htmlBars(d.summary.BySeverity), Units: units, Grid: grid, Limits: pdfLimits(),
	}
	v.NotAssessed.Fixed, _ = na["fixed"].([]string)
	v.NotAssessed.ASI, _ = na["asi"].(string)
	v.NotAssessed.Scopes, _ = na["scopes"].(string)
	v.NotAssessed.Rows, _ = na["rows"].([][]string)
	v.NotAssessed.Unread, _ = na["unread"].([][]string)
	if run.StartedAt != "" {
		v.Times = append(v.Times, "started "+text(run.StartedAt))
	}
	if run.FinishedAt != "" {
		v.Times = append(v.Times, "finished "+text(run.FinishedAt))
	}
	tmpl, err := template.New("report.html").Parse(htmlTemplate)
	if err != nil {
		return nil, fmt.Errorf("%w: html: template: %w", ErrInvalid, err)
	}
	var b bytes.Buffer
	if err := tmpl.Execute(&b, v); err != nil {
		return nil, fmt.Errorf("%w: html: template: %w", ErrInvalid, err)
	}
	if n := entitySplitSecrets(b.Bytes()); n > 0 {
		return nil, fmt.Errorf("%w: %d spans in the html output", ErrLateRedaction, n)
	}

	return b.Bytes(), nil
}

// entitySplitSecrets counts the spans that look like a secret in the text a browser shows for data
// but that the late scan of SafeWriter, which reads the bytes, would not redact in full:
// html/template writes +, ', ", &, < and > as character references.
func entitySplitSecrets(data []byte) int {
	v := view{text: make([]byte, 0, len(data)), start: make([]int, 0, len(data))}
	for i := 0; i < len(data); {
		c, n := charRef(data[i:])
		switch rest := data[i:]; {
		case n > 0:
		case bytes.HasPrefix(rest, []byte("&amp;")):
			c, n = '&', len("&amp;")
		case bytes.HasPrefix(rest, []byte("&lt;")):
			c, n = '<', len("&lt;")
		case bytes.HasPrefix(rest, []byte("&gt;")):
			c, n = '>', len("&gt;")
		default:
			c, n = data[i], 1
		}
		v.add(c, i)
		i += n
	}
	seen := lateMatches(data, false, "html")
	count := 0
	for _, m := range secrets.Detect(string(v.text), "") {
		start, end := v.start[m.Start], v.endOf(m.End, len(data))
		if !slices.ContainsFunc(seen, func(s lateMatch) bool { return s.Start <= start && end <= s.End }) {
			count++
		}
	}

	return count
}

// htmlBars lays out the bar chart of the counts per severity, most severe first; the longest bar
// is 300 units wide.
func htmlBars(by map[string]int) htmlChart {
	severities := []string{"critical", "high", "medium", "low", "info"}
	most := 1
	for _, s := range severities {
		most = max(most, by[s])
	}
	c := htmlChart{Height: len(severities) * 24}
	for i, s := range severities {
		w := max(by[s], 0) * 300 / most
		c.Bars = append(c.Bars, htmlBar{Severity: s, Count: by[s], Y: i*24 + 4, TextY: i*24 + 16, Width: w, CountX: 76 + w})
	}

	return c
}

// htmlUnits returns one section per unit of the result, in its order, then one per unit that only
// a finding or an MCP server names; findings are sorted by severity, the order of the result kept
// within one.
func htmlUnits(d tableData, findings []schema.Finding) ([]htmlUnit, error) {
	var out []htmlUnit
	index := map[string]int{}
	add := func(id, kind, files string) int {
		if i, ok := index[id]; ok {
			return i
		}
		index[id] = len(out)
		out = append(out, htmlUnit{ID: text(id), Kind: kind, Files: files})

		return len(out) - 1
	}
	for _, u := range d.units {
		add(u.ID, text(u.Kind), plural(u.FilesExamined, "file examined", "files examined"))
	}
	sorted := slices.Clone(findings)
	for i, f := range sorted {
		if _, ok := severityRank(f.Severity); !ok {
			return nil, fmt.Errorf("%w: html: finding %d has an unknown severity", ErrInvalid, i)
		}
	}
	slices.SortStableFunc(sorted, func(a, b schema.Finding) int {
		ra, _ := severityRank(a.Severity)
		rb, _ := severityRank(b.Severity)

		return cmp.Compare(ra, rb)
	})
	// section is the section of unit id; a unit that the result does not list gets one that says so.
	section := func(id string) int {
		return add(id, "unit not listed in the result", "files examined not recorded")
	}
	for _, f := range sorted {
		i := section(f.Unit)
		where := text(f.Location.Path)
		if f.Location.StartLine > 0 {
			where += ":" + strconv.Itoa(f.Location.StartLine)
		}
		evidence := "none recorded"
		var compact bytes.Buffer
		if json.Compact(&compact, f.Evidence) == nil && compact.String() != "null" && compact.String() != "{}" {
			evidence = text(compact.String())
		}
		out[i].Findings = append(out[i].Findings, htmlFinding{
			Severity: f.Severity, RuleID: text(f.RuleID), Title: text(f.Title), Where: cmp.Or(where, "—"),
			Message: cmp.Or(text(f.Message), "—"), Evidence: evidence,
			Fix: cmp.Or(text(f.Remediation), "none stated"), ASI: cmp.Or(texts(f.ASI), "none"),
		})
	}
	for _, s := range d.inventory.MCPServers {
		i := section(s.Unit)
		pinned := "unknown"
		if s.Pinned != nil {
			pinned = yesNo(*s.Pinned)
		}
		out[i].Servers = append(out[i].Servers, []string{text(s.Name), clientName(s.Client), text(s.Transport), pinned})
	}

	return out, nil
}

// htmlGrid returns the rows of the OWASP grid. Only an entry with status assessed is shown as
// assessed; a category without any rule is "no rule in this version"; a partial or not-assessed
// category names its rules not assessed and the unparsed files behind it. A missing entry or an
// unknown status is "not assessed". The second value is the sentence of the categories that were not
// assessed, in the same three groups: without rules, with rules not assessed, coverage not known.
func htmlGrid(d tableData, na []schema.NotAssessed, rows [][]string) ([]htmlASI, string) {
	out := make([]htmlASI, 0, asiCount)
	var noRules, skipped, unknown []string
	for i := range asiCount {
		id := fmt.Sprintf("ASI%02d", i+1)
		g := htmlASI{ID: id, Name: rows[i][0], Status: "not assessed", Class: "none", Detail: "the result has no coverage for this category"}
		e, ok := d.coverage[id]
		gaps := "rules not assessed: " + cmp.Or(texts(e.RulesNotAssessed), "none recorded") + "; unparsed files: " +
			cmp.Or(texts(unparsedFiles(id, e, na)), "none recorded")
		switch {
		case !ok:
			unknown = append(unknown, id)
		case e.Status == "assessed":
			g.Status, g.Class, g.Detail = "assessed, "+plural(e.Findings, "finding", "findings"), "assessed", "rules: "+texts(e.Rules)
		case e.Status == "partially_assessed":
			g.Status, g.Class, g.Detail = "partially assessed, "+plural(e.Findings, "finding", "findings"), "partial", gaps
		case e.Status == "not_assessed" && len(e.Rules) == 0 && len(e.RulesNotAssessed) == 0 && e.Findings == 0:
			g.Status, g.Class, g.Detail = "no rule in this version", "norule", "Scan "+text(d.tool.Version)+" has no rule for this category"
			noRules = append(noRules, id)
		case e.Status == "not_assessed":
			g.Status, g.Detail = "not assessed (rules present)", gaps
			skipped = append(skipped, id)
		default:
			g.Detail = "the coverage status in the result is not known"
			unknown = append(unknown, id)
		}
		out = append(out, g)
	}
	asi := "ASI categories without rules in Scan " + text(d.tool.Version) + ": " + cmp.Or(strings.Join(noRules, ", "), "none") +
		". ASI categories whose rules were not assessed: " + cmp.Or(strings.Join(skipped, ", "), "none") + "."
	if len(unknown) > 0 {
		asi += " ASI categories whose coverage is missing or not known: " + strings.Join(unknown, ", ") + "."
	}

	return out, asi
}

// unparsedFiles lists, sorted and once each, the files of the not-assessed entries that apply to
// category id: those of its rules, of the category, or of every category.
func unparsedFiles(id string, e CoverageEntry, na []schema.NotAssessed) []string {
	var out []string
	for _, n := range na {
		applies := n.ASI == id || n.RuleID != "" && slices.Contains(e.Rules, n.RuleID) || n.RuleID == "" && n.ASI == ""
		if n.Path == "" || !applies {
			continue
		}
		file := n.Path
		if n.Unit != "" {
			file += " (" + n.Unit + ")"
		}
		if !slices.Contains(out, file) {
			out = append(out, file)
		}
	}
	slices.Sort(out)

	return out
}
