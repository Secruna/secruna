// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"cmp"
	_ "embed" // the report template and the limits text
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"text/template"
	"time"

	"github.com/secruna/secruna/pkg/schema"
)

//go:embed templates/report.md.tmpl
var reportTemplate string

// limitsText is the fixed block "Limits of this scan" (scan-engine
// §6.2). It is trusted text of the binary and is written as it is.
//
//go:embed limits.md
var limitsText string

// feedStaleAfter is the age from which the known-bad feed is stale (FR-1.14).
const feedStaleAfter = 30 * 24 * time.Hour

// MarkdownOptions selects what the Markdown report adds to the result.
type MarkdownOptions struct {
	// GeneratedAt is the generation time, supplied by the caller; nothing
	// here reads a clock. It is written in the title line unless
	// run.deterministic is set, and it is the reference time of the feed
	// staleness warning only for legacy, non-deterministic results without
	// tool.feed.stale. Missing staleness evidence is reported as not assessed.
	GeneratedAt time.Time
}

// mdTable is one table of the report; Empty is written when it has no rows.
type mdTable struct {
	Header []string
	Rows   [][]string
	Empty  string
}

type mdFinding struct {
	Heading, Where, Evidence, Why, Incident, Fix, OWASP string
}

// mdView is what the template lays out. Every string in it is neutralised
// and escaped or enclosed in a code span, or is fixed text of this file.
type mdView struct {
	Title, StaleFeed, Scope                string
	Severities, ASI, BaselineSeverities    [][]string
	Clients, MCP, Workflows                mdTable
	Findings                               []mdFinding
	Suppressed, Unread, NotAssessed        mdTable
	Baselined, ASIWithoutRules, NotScanned string
	Limits                                 string
}

// Markdown retains schema fields the compact terminal report does not use.
type mdUnit struct {
	unitJSON
	HeadCommit string `json:"head_commit"`
}

type mdWorkflow struct {
	workflowJSON
	AgentJobs []struct {
		Job         string          `json:"job"`
		Agents      []string        `json:"agents"`
		Permissions json.RawMessage `json:"permissions"`
	} `json:"agent_jobs"`
}

// md neutralises one string that originates in scanned content for
// Markdown (scan-engine §6.2, §6.7, SEC-14): the terminal rule first
// (control characters removed, invisible characters shown as \u{…}, line
// breaks as \n, cut at 512 characters), then a backslash before every
// character that could start Markdown syntax: emphasis, code spans, links
// and images, HTML, table cells, headings, lists, strike-through and entities.
// Character references interrupt GFM URL, www and email autolinks before
// inline parsing, while preserving their displayed text.
// The value renders as text and stays on one line and in one table cell.
func md(s string) string {
	var b strings.Builder

	clean := SanitiseTerminal(s)
	marker := mdListMarker(clean)
	for i, r := range clean {
		switch {
		case r == ':' && strings.HasPrefix(clean[i+1:], "//"):
			b.WriteString("&#58;")
			continue
		case r == '.' && i >= 3 && strings.EqualFold(clean[i-3:i], "www"):
			b.WriteString("&#46;")
			continue
		case r == '@':
			b.WriteString("&#64;")
			continue
		}
		if i == marker || strings.ContainsRune("\\`*_[]<>|#!~&", r) {
			b.WriteByte('\\')
		}

		b.WriteRune(r)
	}

	return b.String()
}

// mdListMarker finds a leading unordered or ordered list marker after spaces.
// CommonMark ordered markers have one to nine ASCII digits followed by . or ).
func mdListMarker(s string) int {
	text := strings.TrimLeft(s, " ")
	start := len(s) - len(text)
	if strings.HasPrefix(text, "-") || strings.HasPrefix(text, "+") {
		return start
	}
	for i := 0; i < len(text) && i <= 9; i++ {
		if text[i] < '0' || text[i] > '9' {
			if i > 0 && (text[i] == '.' || text[i] == ')') && (i+1 == len(text) || text[i+1] == ' ') {
				return start + i
			}
			break
		}
	}
	return -1
}

// mdCode keeps paths and commands literal, with a fence longer than any
// backtick run in the value. Code spans do not interpret HTML, entities or
// links. GFM splits table cells before inline parsing, so only table values
// need a backslash before each pipe; other backslashes stay literal.
func mdCode(s string, table bool) string {
	text := SanitiseTerminal(s)
	if text == "" {
		return "—"
	}
	longest, run := 0, 0
	for _, r := range text {
		if r == '`' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	fence := strings.Repeat("`", longest+1)
	if table {
		text = strings.ReplaceAll(text, "|", `\|`)
	}
	if strings.HasPrefix(text, "`") || strings.HasSuffix(text, "`") ||
		strings.HasPrefix(text, " ") && strings.HasSuffix(text, " ") && strings.Trim(text, " ") != "" {
		text = " " + text + " "
	}
	return fence + text + fence
}

// cell is md(s), or a dash for an empty value.
func cell(s string) string {
	if s == "" {
		return "—"
	}

	return md(s)
}

func mdList(items []string) string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, md(it))
	}

	return strings.Join(out, ", ")
}

// RenderMarkdown renders the result as the Markdown report of
// scan-engine §6.2 in the outline of ux §5.1. It reads only the
// result and opts. A member that does not decode, a finding with an unknown
// severity, or a template error is ErrInvalid and no output.
func RenderMarkdown(res schema.Result, opts MarkdownOptions) ([]byte, error) {
	d, err := decodeTableData(res)
	if err != nil {
		return nil, err
	}

	// The shared run decoder uses a bool; retain presence here so absent
	// or null evidence cannot support the no-network statement.
	var network struct {
		Used *bool `json:"network_used"`
	}
	if json.Unmarshal(res.Run, &network) != nil {
		return nil, fmt.Errorf("%w: markdown: member run does not decode", ErrInvalid)
	}

	var baselined struct {
		Count      *int            `json:"count"`
		BySeverity map[string]*int `json:"by_severity"`
	}
	if json.Unmarshal(res.Baselined, &baselined) != nil || baselined.Count == nil {
		return nil, fmt.Errorf("%w: markdown: member baselined does not decode", ErrInvalid)
	}

	var units []mdUnit
	if json.Unmarshal(res.Units, &units) != nil {
		return nil, fmt.Errorf("%w: markdown: unit metadata does not decode", ErrInvalid)
	}
	var inventory struct {
		Workflows []mdWorkflow `json:"workflows"`
	}
	if json.Unmarshal(res.Inventory, &inventory) != nil {
		return nil, fmt.Errorf("%w: markdown: workflow metadata does not decode", ErrInvalid)
	}
	workflows, err := mdWorkflows(inventory.Workflows)
	if err != nil {
		return nil, err
	}

	findings, err := mdFindings(res.Findings)
	if err != nil {
		return nil, err
	}

	v := mdView{
		Title: mdTitle(d, opts, network.Used), StaleFeed: mdStaleFeed(d, opts.GeneratedAt), Scope: mdScope(d, units),
		Severities: mdSeverities(d.summary), ASI: mdASI(d.coverage, d.tool.Version),
		Clients: mdClients(d.inventory.Clients), MCP: mdMCP(d.inventory.MCPServers), Workflows: workflows,
		Findings: findings, Suppressed: mdSuppressed(res.Suppressed), Unread: mdUnread(res.Diagnostics),
		Baselined:          plural(*baselined.Count, "finding is", "findings are") + " baselined.",
		BaselineSeverities: mdBaselineCounts(*baselined.Count, baselined.BySeverity),
		NotScanned:         notScanned(d.run), Limits: strings.TrimRight(limitsText, "\n"),
	}
	v.ASIWithoutRules, v.NotAssessed = mdNotAssessed(d, res.NotAssessed)

	tmpl, err := template.New("report.md").Funcs(template.FuncMap{
		"row": func(cells []string) string { return "| " + strings.Join(cells, " | ") + " |" },
		"delimiter": func(cells []string) string {
			return "|" + strings.Repeat("---|", len(cells))
		},
	}).Parse(reportTemplate)
	if err != nil {
		return nil, fmt.Errorf("%w: markdown: template: %w", ErrInvalid, err)
	}

	var b bytes.Buffer
	if err := tmpl.Execute(&b, v); err != nil {
		return nil, fmt.Errorf("%w: markdown: template: %w", ErrInvalid, err)
	}

	return b.Bytes(), nil
}

// feedDate is the date of the feed and whether it is readable.
func feedDate(f feedJSON) (time.Time, bool) {
	if len(f.PublishedAt) < len("2006-01-02") {
		return time.Time{}, false
	}

	t, err := time.Parse("2006-01-02", f.PublishedAt[:len("2006-01-02")])

	return t, err == nil
}

func mdTitle(d tableData, opts MarkdownOptions, networkUsed *bool) string {
	feed := "known-bad feed: none"

	if feedPresent(d.tool.Feed) {
		feed = "known-bad feed (date unknown)"
		if t, ok := feedDate(d.tool.Feed); ok {
			feed = "known-bad feed " + t.Format("2006-01-02")
		}
	}

	network := "network use: not assessed"
	if networkUsed != nil {
		network = "no network used"
		if *networkUsed {
			network = "network used: hosts not recorded"
			if len(d.run.NetworkHosts) > 0 {
				network = "network used: " + mdList(d.run.NetworkHosts)
			}
		}
	}

	title := fmt.Sprintf("Secruna %s · rules %s · %s · %s",
		md(d.tool.Version), md(d.tool.RulesVersion), feed, network)
	if !d.run.Deterministic && !opts.GeneratedAt.IsZero() {
		title = "Generated " + opts.GeneratedAt.UTC().Format("2006-01-02 15:04") + " UTC · " + title
	}

	return title
}

func feedPresent(f feedJSON) bool {
	return f.Stale != nil || f.Entries > 0 || f.FeedVersion > 0 || f.PublishedAt != ""
}

// mdStaleFeed preserves the scan-time decision. Generation time cannot
// change a deterministic result; legacy results must expose missing evidence.
// A feed without entries and without a stale member is the development
// fallback, whose staleness the scan never evaluates: it is not
// assessed, whatever the generation time.
func mdStaleFeed(d tableData, generated time.Time) string {
	f := d.tool.Feed
	if f.Stale == nil && feedPresent(f) && (d.run.Deterministic || generated.IsZero() || f.Entries == 0) {
		return "the known-bad feed staleness: not assessed; no scan-time decision is recorded."
	}
	return staleFeed(f, generated)
}

// staleFeed is the warning under the title when the feed in use is stale.
// tool.feed.stale decides when it is present (the scan date of the run,
// scan-engine §8.8); a result without it is judged at the generation
// time, and a feed whose date cannot be read is treated as stale.
// A non-nil stale flag identifies an evaluated feed even when it has no entries.
func staleFeed(f feedJSON, now time.Time) string {
	if f.Stale == nil && (!feedPresent(f) || now.IsZero()) {
		return ""
	}

	t, ok := feedDate(f)
	if !ok {
		return "the known-bad feed has no readable publication date; treat its matches as out of date."
	}

	reference := "the scan date"

	switch {
	case f.Stale != nil && !*f.Stale, f.Stale == nil && now.Sub(t) <= feedStaleAfter:
		return ""
	case f.Stale == nil:
		reference = "this report was generated"
	}

	// The diagnostic feed_stale (internal/scan/feed) uses the same words.
	return "the known-bad feed was published on " + t.Format("2006-01-02") + ", more than 30 days before " + reference +
		"; it is still applied, but servers listed since then are not matched."
}

func mdScope(d tableData, units []mdUnit) string {
	var ids []string

	repos, users, others := 0, 0, 0

	for _, u := range units {
		id := md(u.ID)
		if u.HeadCommit != "" {
			id += " @ " + md(string([]rune(u.HeadCommit)[:min(7, len([]rune(u.HeadCommit)))]))
		}
		ids = append(ids, id)

		switch u.Kind {
		case "repository":
			repos++
		case "user":
			users++
		default:
			others++
		}
	}

	var kinds []string
	if repos > 0 {
		kinds = append(kinds, plural(repos, "repository", "repositories"))
	}

	if users > 0 {
		kinds = append(kinds, "user configuration")
	}

	if others > 0 {
		kinds = append(kinds, plural(others, "other unit", "other units"))
	}

	if len(kinds) == 0 {
		kinds = append(kinds, "no unit")
	}

	state := "scan complete"
	if !d.run.Complete {
		state = "scan incomplete: " + cell(d.run.IncompleteReason)
	}

	return fmt.Sprintf("Scope: %s (%s) · scope %s · %s", strings.Join(kinds, ", "), strings.Join(ids, ", "), cell(d.run.Scope), state)
}

func mdSeverities(s summaryJSON) [][]string {
	var rows [][]string
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		rows = append(rows, []string{sev, strconv.Itoa(s.BySeverity[sev])})
	}

	return rows
}

func mdBaselineCounts(total int, counts map[string]*int) [][]string {
	var rows [][]string
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		count := "not recorded"
		if n := counts[sev]; n != nil {
			count = strconv.Itoa(*n)
		} else if total == 0 && len(counts) == 0 {
			count = "0"
		}
		rows = append(rows, []string{sev, count})
	}
	return rows
}

// mdASI is the ten-row ASI table (FR-1.13). A category absent from the
// coverage or with an unknown status is not assessed, never a count. The
// names are those of the OWASP Top 10 for Agentic Applications
// (scan-rules-catalogue, ASI mapping).
func mdASI(cov map[string]CoverageEntry, version string) [][]string {
	asiNames := [asiCount]string{
		"Agent Goal Hijack", "Tool Misuse", "Identity & Privilege Abuse", "Agentic Supply Chain Vulnerabilities",
		"Unexpected Code Execution", "Memory & Context Poisoning", "Insecure Inter-Agent Communication",
		"Cascading Failures", "Human-Agent Trust Exploitation", "Rogue Agents",
	}
	rows := make([][]string, 0, asiCount)

	for i := range asiCount {
		id := fmt.Sprintf("ASI%02d", i+1)
		e := cov[id]
		value := "not assessed (rules present)"
		if len(e.Rules) == 0 {
			value = "not assessed by Scan " + md(version)
		}

		switch e.Status {
		case "assessed":
			value = strconv.Itoa(e.Findings)
		case "partially_assessed":
			value = strconv.Itoa(e.Findings) + " (partially assessed"
			if len(e.RulesNotAssessed) > 0 {
				value += "; not assessed: " + mdList(e.RulesNotAssessed)
			}

			value += ")"
		}

		rows = append(rows, []string{id + " " + asiNames[i], value}) // fixed text of this file
	}

	return rows
}

func mdClients(cs []clientJSON) mdTable {
	t := mdTable{Header: []string{"Client", "Scope", "Unit", "Configuration files"}, Empty: "No agent client was found."}
	for _, c := range cs {
		files := make([]string, 0, len(c.ConfigFiles))
		for _, path := range c.ConfigFiles {
			files = append(files, mdCode(path, true))
		}
		t.Rows = append(t.Rows, []string{mdClient(c.Client), cell(c.Scope), cell(c.Unit), strings.Join(files, ", ")})
	}

	return t
}

// mdClient is the display name of a known client id, or the escaped id.
func mdClient(id string) string {
	if name := clientName(id); name != SanitiseTerminal(id) {
		return name
	}

	return cell(id)
}

func mdMCP(servers []MCPServerRecord) mdTable {
	t := mdTable{
		Header: []string{"Name", "Client", "Scope", "Unit", "Transport", "Command or host", "Pinned", "Identity"},
		Empty:  "No MCP server was found.",
	}

	for _, s := range servers {
		launcher := mdCode(s.Command, true)
		if s.Command == "" && s.URLHost != "" {
			launcher = md(s.URLScheme + "://" + s.URLHost)
		}

		pinned := "unknown"
		if s.Pinned != nil {
			pinned = map[bool]string{true: "yes", false: "no"}[*s.Pinned]
		}

		// The short form of the launch identity: sl1: and 12 characters.
		id := "unknown"
		if strings.HasPrefix(s.LaunchID, "sl1:") && len(s.LaunchID) >= len("sl1:")+12 {
			id = md(s.LaunchID[:len("sl1:")+12])
		}

		t.Rows = append(t.Rows, []string{
			cell(s.Name), mdClient(s.Client), cell(s.Scope), cell(s.Unit), cell(s.Transport), cmp.Or(launcher, "—"), pinned, id,
		})
	}

	return t
}

func mdWorkflows(ws []mdWorkflow) (mdTable, error) {
	t := mdTable{Header: []string{"Workflow", "Unit", "Triggers", "Agent jobs", "Permissions"}, Empty: "No workflow with an agent was found."}

	for _, w := range ws {
		jobs := make([]string, 0, len(w.AgentJobs))
		var permissions []string
		for _, j := range w.AgentJobs {
			jobs = append(jobs, md(j.Job)+": "+mdList(j.Agents))
			permission, err := mdPermissions(j.Permissions)
			if err != nil {
				return mdTable{}, err
			}
			permissions = append(permissions, md(j.Job)+": "+permission)
		}

		t.Rows = append(t.Rows, []string{mdCode(w.Path, true), cell(w.Unit), cmp.Or(mdList(w.Triggers), "—"), strings.Join(jobs, "; "), cmp.Or(strings.Join(permissions, "; "), "not recorded")})
	}

	return t, nil
}

// mdPermissions accepts the schema's string or scope-to-level map; sorting
// map keys keeps the report independent of map iteration order.
func mdPermissions(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return "not recorded", nil
	}
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return cmp.Or(md(text), "not recorded"), nil
	}
	var scopes map[string]string
	if json.Unmarshal(raw, &scopes) != nil {
		return "", fmt.Errorf("%w: markdown: workflow permissions do not decode", ErrInvalid)
	}
	var parts []string
	for _, scope := range slices.Sorted(maps.Keys(scopes)) {
		parts = append(parts, md(scope)+": "+cell(scopes[scope]))
	}
	return cmp.Or(strings.Join(parts, ", "), "{}"), nil
}

func location(l schema.Location) string {
	s := cell(l.Path)
	if l.StartLine > 0 {
		s += ":" + strconv.Itoa(l.StartLine)
	}
	return s
}

func mdLocation(l schema.Location, table bool) string {
	s := l.Path
	if l.StartLine > 0 {
		s += ":" + strconv.Itoa(l.StartLine)
	}

	return mdCode(s, table)
}

// mdWhy says where the rationale of the rule is; the result does not carry
// it. secruna rules show knows only the embedded catalogue, so a rule marked
// custom or without the reserved SCN- prefix is never sent there.
func mdWhy(f schema.Finding) string {
	id := md(f.RuleID)
	if f.Custom || !strings.HasPrefix(f.RuleID, "SCN-") {
		return "the rationale of " + id + " is in the custom rule file that defines it"
	}

	return "the rationale of " + id + " is shown by secruna rules show " + id
}

// mdFindings orders the findings by severity, critical first, keeping the
// order of the result within a severity.
func mdFindings(in []schema.Finding) ([]mdFinding, error) {
	fs := slices.Clone(in)

	for i, f := range fs {
		if _, ok := severityRank(f.Severity); !ok {
			return nil, fmt.Errorf("%w: markdown: finding %d has an unknown severity", ErrInvalid, i)
		}
	}

	slices.SortStableFunc(fs, func(a, b schema.Finding) int {
		ra, _ := severityRank(a.Severity)
		rb, _ := severityRank(b.Severity)

		return cmp.Compare(ra, rb)
	})

	out := make([]mdFinding, 0, len(fs))

	for _, f := range fs {
		where := mdLocation(f.Location, false)
		if f.Location.Key != "" {
			// "key <pointer>" resembles a credential assignment to the late
			// entropy detector. Use a location label without key context.
			where += " (field " + md(f.Location.Key) + ")"
		}

		out = append(out, mdFinding{
			Heading:  strings.ToUpper(f.Severity) + " · " + md(f.RuleID) + " · " + md(f.Title),
			Where:    where + " · unit " + cell(f.Unit),
			Evidence: cmp.Or(md(f.Message), "none recorded"),
			Why:      mdWhy(f),
			Incident: cmp.Or(mdList(f.References), "none recorded"),
			Fix:      cmp.Or(md(f.Remediation), "none given"),
			OWASP:    cmp.Or(mdList(f.ASI), "none"),
		})
	}

	return out, nil
}

func mdSuppressed(ss []schema.Suppressed) mdTable {
	t := mdTable{Header: []string{"Rule", "Location", "Reason", "Expires"}, Empty: "No finding was suppressed."}

	for _, s := range ss {
		expires := "never"
		if s.Suppression.Expires != "" {
			expires = md(s.Suppression.Expires)
		}

		t.Rows = append(t.Rows, []string{
			cell(s.Finding.RuleID), mdLocation(s.Finding.Location, true), cell(s.Suppression.Reason), expires,
		})
	}

	return t
}

// mdUnread lists the diagnostics of class error and warning.
func mdUnread(ds []schema.Diagnostic) mdTable {
	t := mdTable{Header: []string{"Path", "Class", "Message"}, Empty: "Every file was read."}

	for _, dg := range ds {
		if dg.Class != "error" && dg.Class != "warning" {
			continue
		}

		path := cmp.Or(dg.Path, dg.Unit)
		if dg.Line > 0 {
			path += ":" + strconv.Itoa(dg.Line)
		}

		t.Rows = append(t.Rows, []string{mdCode(path, true), dg.Class, cell(dg.Message)})
	}

	return t
}

// mdNotAssessed is the line of ASI categories not assessed and the table of
// rules and inputs not assessed.
func mdNotAssessed(d tableData, nas []schema.NotAssessed) (string, mdTable) {
	var noRules, skipped []string

	for i := range asiCount {
		id := fmt.Sprintf("ASI%02d", i+1)
		e := d.coverage[id]

		switch {
		case e.Status == "assessed" || e.Status == "partially_assessed":
		case len(e.Rules) == 0:
			noRules = append(noRules, id)
		default:
			skipped = append(skipped, id)
		}
	}

	line := "ASI categories without rules in Scan " + md(d.tool.Version) + ": " + cmp.Or(strings.Join(noRules, ", "), "none") + "."
	if len(skipped) > 0 {
		line += " ASI categories whose rules were not assessed: " + strings.Join(skipped, ", ") + "."
	}

	t := mdTable{Header: []string{"Rule", "ASI", "Unit", "Path", "Reason", "Detail"}, Empty: "No rule or input was skipped."}
	for _, na := range nas {
		t.Rows = append(t.Rows, []string{cell(na.RuleID), cell(na.ASI), cell(na.Unit), mdCode(na.Path, true), cell(na.Reason), cell(na.Detail)})
	}

	return line, t
}

// notScanned names the scopes the run did not scan; an unknown scope is
// not taken as everything scanned.
func notScanned(r runJSON) string {
	switch r.Scope {
	case "repo":
		return "Scopes not scanned: user (this machine's agent settings; use --scope user or --scope all)."
	case "user":
		return "Scopes not scanned: repository."
	case "all":
		return "Scopes not scanned: none."
	default:
		return "Scopes not scanned: unknown; the run's scope is not recorded."
	}
}
