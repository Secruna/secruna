// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/secruna/secruna/pkg/schema"
)

// SGR sequences of the severity words. They are the only escape sequences
// the table writes, and only when TableOptions.Color is set.
const (
	sgrCritical = "\x1b[1;31m"
	sgrHigh     = "\x1b[31m"
	sgrMedium   = "\x1b[33m"
	sgrLow      = "\x1b[36m"
	sgrInfo     = "\x1b[2m"
	sgrReset    = "\x1b[0m"
)

const (
	defaultTableWidth = 100
	minTableWidth     = 40
	findingIndent     = "          " // ten columns, under the rule id
	labelIndent       = "         "  // nine columns, under the value of Scanned, Found, Checked
	checkedPaths      = ".claude/  .cursor/  .codex/  .mcp.json  .vscode/mcp.json  .github/workflows/  AGENTS.md  CLAUDE.md"
	checkedUser       = "settings of this user and machine for Claude Code, Cursor, Codex, GitHub Copilot, VS Code"
)

// TableOptions selects how the table is rendered.
type TableOptions struct {
	Color    bool // colour the severity words; decide with TableColor
	Width    int  // terminal width in characters; 0 or less selects 100
	ShowInfo bool // show info findings: --verbose or --min-severity info
}

// DefaultStdoutFormat is the format written to stdout without --output:
// table on a terminal, Markdown otherwise (scan-engine §6.3).
func DefaultStdoutFormat(stdoutIsTTY bool) string {
	if stdoutIsTTY {
		return "table"
	}

	return "md"
}

// TableColor reports whether the table is coloured: only when stdout is a
// terminal, --no-color is absent and NO_COLOR is not set to any value,
// the empty value included (scan-engine §6.3, NFR-0.13). A nil lookupEnv
// selects no colour.
func TableColor(stdoutIsTTY, noColorFlag bool, lookupEnv func(string) (string, bool)) bool {
	if !stdoutIsTTY || noColorFlag || lookupEnv == nil {
		return false
	}

	_, set := lookupEnv("NO_COLOR")

	return !set
}

// StdoutSettings are the flags and the environment that decide how the
// result is written to stdout. The environment is read only by cmd/secruna
// and is passed in as LookupEnv (os.LookupEnv); nil reads nothing.
type StdoutSettings struct {
	NoColorFlag bool   // --no-color
	Verbose     bool   // --verbose
	MinSeverity string // --min-severity
	LookupEnv   func(string) (string, bool)
}

// ForStdout returns the default format of stdout and the table options
// (scan-engine §6.3). Stdout is a terminal when it is a character device;
// a nil stdout or one whose mode cannot be read is not (fail closed: no
// colour, Markdown). The width is COLUMNS when it is a positive number,
// otherwise 100. Stdout is only stat'ed, never written: it is an interface,
// not an os.File, so that the renderer package holds no file it could write
// to outside SafeWriter (rule SEC-19).
func ForStdout(stdout interface{ Stat() (fs.FileInfo, error) }, s StdoutSettings) (string, TableOptions) {
	tty := false

	if stdout != nil {
		if fi, err := stdout.Stat(); err == nil {
			tty = fi.Mode()&os.ModeCharDevice != 0
		}
	}

	opts := TableOptions{
		Color:    TableColor(tty, s.NoColorFlag, s.LookupEnv),
		Width:    defaultTableWidth,
		ShowInfo: s.Verbose || s.MinSeverity == "info",
	}

	if s.LookupEnv != nil {
		if v, ok := s.LookupEnv("COLUMNS"); ok {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				opts.Width = n
			}
		}
	}

	return DefaultStdoutFormat(tty), opts
}

// tableData holds the members of the result that the table reads.
type tableData struct {
	tool      toolJSON
	run       runJSON
	timing    timingJSON
	units     []unitJSON
	inventory inventoryJSON
	coverage  map[string]CoverageEntry
	summary   summaryJSON
}

// timingJSON is the duration of the run; --deterministic omits it.
type timingJSON struct {
	DurationMS *int64 `json:"duration_ms"`
}

func decodeTableData(res schema.Result) (tableData, error) {
	var d tableData

	members := []struct {
		name string
		raw  json.RawMessage
		dst  any
	}{
		{"tool", res.Tool, &d.tool},
		{"run", res.Run, &d.run},
		{"run", res.Run, &d.timing},
		{"units", res.Units, &d.units},
		{"inventory", res.Inventory, &d.inventory},
		{"coverage", res.Coverage, &d.coverage},
		{"summary", res.Summary, &d.summary},
	}
	for _, m := range members {
		if bytes.Equal(bytes.TrimSpace(m.raw), []byte("null")) || json.Unmarshal(m.raw, m.dst) != nil {
			return tableData{}, fmt.Errorf("%w: table: member %s does not decode", ErrInvalid, m.name)
		}
	}

	return d, nil
}

// RenderTable renders the result as the terminal table of scan-engine
// §6.3 in the layout of ux §2.2. Every string read from the result passes
// SanitiseTerminal; the only escape sequences written are the colours of
// the severity words when opts.Color is set. A result whose members do not
// decode is ErrInvalid and no output.
func RenderTable(res schema.Result, opts TableOptions) ([]byte, error) {
	d, err := decodeTableData(res)
	if err != nil {
		return nil, err
	}

	t := table{width: opts.Width, color: opts.Color}
	if t.width <= 0 {
		t.width = defaultTableWidth
	}

	t.width = max(t.width, minTableWidth)

	var shown []schema.Finding

	for _, f := range res.Findings {
		if f.Severity != "info" || opts.ShowInfo {
			shown = append(shown, f)
		}
	}

	t.add(header(d), "")

	if w := staleFeed(d.tool.Feed, time.Time{}); w != "" {
		t.add("Warning  "+SanitiseTerminal(w), labelIndent)
	}

	inv := d.inventory
	if len(res.Findings) == 0 && len(res.Suppressed) == 0 && len(inv.Clients) == 0 && len(inv.MCPServers) == 0 && len(inv.Workflows) == 0 {
		t.scanned(d, res.Diagnostics)
		t.add("No agent configuration found.", "")
		t.checked(d.run.Scope)

		if d.run.Scope == "repo" {
			t.add("Tip      --scope user also checks this machine's agent settings.", labelIndent)
		}

		// ux §2.2 ends here for exit 0; any other exit code is said.
		if d.run.ExitCode != 0 {
			t.add(exitLine(d.run), "")
		}

		return t.bytes(), nil
	}

	t.add("", "")
	t.scanned(d, res.Diagnostics)
	t.add("Found    "+found(inv), labelIndent)
	t.add("", "")

	for _, f := range shown {
		t.finding(f)
		t.add("", "")
	}

	t.suppressed(res.Suppressed)

	hidden := d.summary.Hidden + len(res.Findings) - len(shown)
	t.add("Summary   "+summaryLine(d.summary, opts.ShowInfo, hidden), findingIndent)
	t.owasp(d.coverage, d.tool.Version, res.NotAssessed, d.run.Complete)
	t.add("", "")

	details := "Details   "
	if len(shown) > 0 {
		details += "secruna rules show " + SanitiseTerminal(shown[0].RuleID) + "        "
	}

	t.add(details+"Full report: --output md=report.md", findingIndent)
	t.add(exitLine(d.run), "")

	return t.bytes(), nil
}

// table collects the wrapped lines of the output.
type table struct {
	width int
	color bool
	lines []string
}

func (t *table) add(line, cont string) {
	t.lines = append(t.lines, wrap(line, cont, t.width)...)
}

func (t *table) bytes() []byte {
	return []byte(strings.Join(t.lines, "\n") + "\n")
}

// checked names what a run of the scope looks at; an unknown scope claims
// nothing.
func (t *table) checked(scope string) {
	switch scope {
	case "repo":
		t.add("Checked  "+checkedPaths, labelIndent)
	case "user":
		t.add("Checked  "+checkedUser, labelIndent)
	case "all":
		t.add("Checked  "+checkedPaths, labelIndent)
		t.add(labelIndent+checkedUser, labelIndent)
	}
}

func (t *table) scanned(d tableData, diags []schema.Diagnostic) {
	ids := make([]string, 0, len(d.units))
	repos, users, others := 0, 0, 0

	for _, u := range d.units {
		ids = append(ids, SanitiseTerminal(u.ID))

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

	kinds = append(kinds, plural(d.run.FilesExamined, "file", "files"))
	if ms := d.timing.DurationMS; ms != nil && *ms >= 0 {
		tenths := *ms/100 + *ms%100/50 // rounded half up, without a float
		kinds = append(kinds, fmt.Sprintf("%d.%d s", tenths/10, tenths%10))
	}

	t.add("Scanned  "+strings.Join(ids, "  ")+"  ("+strings.Join(kinds, ", ")+")", labelIndent)

	if !d.run.Complete {
		reason := SanitiseTerminal(d.run.IncompleteReason)
		if reason == "" {
			reason = "reason not given"
		}

		t.add("Incomplete "+reason, labelIndent)
	}

	t.unread(diags)
}

// maxUnreadListed is how many unreadable files the table names.
const maxUnreadListed = 10

// unread names the files with an error diagnostic, once each, with the
// first message about it; an error without a path counts as one entry.
func (t *table) unread(diags []schema.Diagnostic) {
	var entries []string

	seen := map[string]bool{}

	for _, dg := range diags {
		if dg.Class != "error" {
			continue
		}

		key := dg.Unit + "\x00" + dg.Path
		if dg.Path != "" && seen[key] {
			continue
		}

		seen[key] = true

		loc := cmp.Or(SanitiseTerminal(dg.Path), "(no path)")
		if dg.Line > 0 {
			loc += ":" + strconv.Itoa(dg.Line)
		}

		if msg := SanitiseTerminal(dg.Message); msg != "" {
			loc += "   " + msg
		}

		entries = append(entries, loc)
	}

	if len(entries) == 0 {
		return
	}

	t.add("Unread   "+plural(len(entries), "file", "files")+" could not be read; rules on them are not assessed. Fix them and run again:", labelIndent)

	for i, e := range entries {
		if i == maxUnreadListed {
			t.add(labelIndent+"… "+strconv.Itoa(len(entries)-maxUnreadListed)+" more; details: --output md=report.md", labelIndent)

			break
		}

		t.add(labelIndent+e, labelIndent)
	}
}

func (t *table) finding(f schema.Finding) {
	sev := strings.ToUpper(SanitiseTerminal(f.Severity))
	head := wrap(fmt.Sprintf("%-8s  %s  %s", sev, SanitiseTerminal(f.RuleID), SanitiseTerminal(f.Title)), findingIndent, t.width)

	if sgr := severitySGR(f.Severity); t.color && sgr != "" {
		head[0] = sgr + sev + sgrReset + strings.TrimPrefix(head[0], sev)
	}

	t.lines = append(t.lines, head...)

	loc := SanitiseTerminal(f.Location.Path)
	if f.Location.StartLine > 0 {
		loc += ":" + strconv.Itoa(f.Location.StartLine)
	}

	detail := SanitiseTerminal(f.Message)
	if detail == "" {
		detail = SanitiseTerminal(f.Location.Key)
	}

	switch {
	case f.Location.Path == "." && f.Location.StartLine == 0 && detail != "":
		loc = detail
	case detail != "":
		loc += "   " + detail
	}

	t.add(findingIndent+loc, findingIndent)

	if f.Remediation != "" {
		t.add(findingIndent+"Fix: "+SanitiseTerminal(f.Remediation), findingIndent)
	}
}

// suppressed lists every suppressed finding, info included, with its
// location and the expiry and reason of its entry (scan-engine §7.1 item 6).
func (t *table) suppressed(ss []schema.Suppressed) {
	if len(ss) == 0 {
		return
	}

	t.add("Suppressed", "")

	for _, s := range ss {
		loc := SanitiseTerminal(s.Finding.Location.Path)
		if s.Finding.Location.StartLine > 0 {
			loc += ":" + strconv.Itoa(s.Finding.Location.StartLine)
		}

		expires := cmp.Or(SanitiseTerminal(s.Suppression.Expires), "never")
		t.add(findingIndent+SanitiseTerminal(s.Finding.RuleID)+"  "+loc+"   expires "+expires, findingIndent)
		t.add(findingIndent+"Reason: "+SanitiseTerminal(s.Suppression.Reason), findingIndent)
	}

	t.add("", "")
}

// owasp writes the ASI categories: those with rules with their findings and
// "(partial)" or "(not assessed)", then the categories without any rule,
// then the reasons of the rule checks not assessed. A category is without
// rules only when it has no rule, no rule proven by a finding and no
// finding; an absent or unknown status is never shown as assessed.
func (t *table) owasp(cov map[string]CoverageEntry, version string, nas []schema.NotAssessed, complete bool) {
	var withRules, noRules []string

	gap := false

	for i := 1; i <= asiCount; i++ {
		id := fmt.Sprintf("ASI%02d", i)
		e := cov[id]

		if len(e.Rules) == 0 && len(e.RulesNotAssessed) == 0 && e.Findings == 0 && e.Status != "assessed" && e.Status != "partially_assessed" {
			noRules = append(noRules, id)

			continue
		}

		switch e.Status {
		case "assessed":
			withRules = append(withRules, fmt.Sprintf("%s %d", id, e.Findings))
		case "partially_assessed":
			gap = true

			withRules = append(withRules, fmt.Sprintf("%s %d (partial)", id, e.Findings))
		default: // not_assessed or unknown
			gap = true

			withRules = append(withRules, fmt.Sprintf("%s %d (not assessed)", id, e.Findings))
		}
	}

	line := "OWASP     "
	if len(withRules) > 0 {
		t.add(line+strings.Join(withRules, " · "), findingIndent)
		line = findingIndent
	}

	if len(noRules) > 0 {
		t.add(line+strings.Join(noRules, ", ")+": not assessed by Scan "+majorMinor(SanitiseTerminal(version)), findingIndent)
	}

	if gap {
		t.add(findingIndent+"Rule checks not assessed: "+notAssessedReasons(nas, complete)+"; details: --output md=report.md", findingIndent)
	}
}

// notAssessedReasons counts the not-assessed entries by reason, in the
// order of first appearance.
func notAssessedReasons(nas []schema.NotAssessed, complete bool) string {
	var order []string

	counts := map[string]int{}

	for _, na := range nas {
		r := cmp.Or(SanitiseTerminal(na.Reason), "reason not recorded")
		if counts[r] == 0 {
			order = append(order, r)
		}

		counts[r]++
	}

	parts := make([]string, 0, len(order)+1)
	for _, r := range order {
		parts = append(parts, r+" "+strconv.Itoa(counts[r]))
	}

	if !complete {
		parts = append(parts, "run incomplete")
	}

	if len(parts) == 0 {
		return "reason not recorded"
	}

	return strings.Join(parts, " · ")
}

func header(d tableData) string {
	feed := "known-bad feed: none"
	if (d.tool.Feed.Stale != nil || d.tool.Feed.Entries > 0) && len(d.tool.Feed.PublishedAt) >= len("2006-01-02") {
		feed = "known-bad feed " + SanitiseTerminal(d.tool.Feed.PublishedAt[:len("2006-01-02")])
	}

	network := "no network used"
	if d.run.NetworkUsed {
		hosts := make([]string, 0, len(d.run.NetworkHosts))
		for _, h := range d.run.NetworkHosts {
			hosts = append(hosts, SanitiseTerminal(h))
		}

		network = "network used: " + strings.Join(hosts, ", ")
	}

	return fmt.Sprintf("Secruna Scan %s · rules %s (%d) · %s · %s",
		SanitiseTerminal(d.tool.Version), SanitiseTerminal(d.tool.RulesVersion), d.tool.RulesCount, feed, network)
}

// clientName is the display name of a client id of the inventory. The id
// generic stands for several products; it and every id without a name here are
// printed neutralised as they are.
func clientName(id string) string {
	switch id {
	case "claude-code":
		return "Claude Code"
	case "cursor":
		return "Cursor"
	case "codex":
		return "Codex"
	case "copilot":
		return "GitHub Copilot"
	case "vscode":
		return "VS Code"
	case "gemini-cli":
		return "Gemini CLI"
	case "windsurf":
		return "Windsurf"
	case "github-actions":
		return "GitHub Actions"
	default:
		return SanitiseTerminal(id)
	}
}

func found(inv inventoryJSON) string {
	var parts []string

	for _, c := range inv.Clients {
		p := clientName(c.Client) + " (" + SanitiseTerminal(c.Scope) + ")"
		if !slices.Contains(parts, p) {
			parts = append(parts, p)
		}
	}

	if n := len(inv.MCPServers); n > 0 {
		parts = append(parts, plural(n, "MCP server", "MCP servers"))
	}

	if n := len(inv.Workflows); n > 0 {
		parts = append(parts, plural(n, "workflow", "workflows"))
	}

	if len(parts) == 0 {
		return "no agent client, MCP server or workflow in the inventory"
	}

	return strings.Join(parts, ", ")
}

func summaryLine(s summaryJSON, showInfo bool, hidden int) string {
	sevs := []string{"critical", "high", "medium", "low"}
	if showInfo {
		sevs = append(sevs, "info")
	}

	parts := make([]string, 0, len(sevs)+3)
	for _, sev := range sevs {
		parts = append(parts, fmt.Sprintf("%d %s", s.BySeverity[sev], sev))
	}

	parts = append(parts, fmt.Sprintf("%d suppressed", s.Suppressed))
	if s.Baselined > 0 {
		parts = append(parts, fmt.Sprintf("%d baselined", s.Baselined))
	}

	if hidden > 0 {
		parts = append(parts, fmt.Sprintf("%d hidden", hidden))
	}

	return strings.Join(parts, " · ")
}

func exitLine(r runJSON) string {
	failOn := SanitiseTerminal(r.FailOn)

	switch {
	case r.ExitCode == 1:
		return "Exit 1 (findings at or above: " + failOn + ")"
	case r.ExitCode == 0 && r.FailOn == "none":
		return "Exit 0 (--fail-on none)"
	case r.ExitCode == 0:
		return "Exit 0 (no findings at or above: " + failOn + ")"
	default:
		return "Exit " + strconv.Itoa(r.ExitCode)
	}
}

func severitySGR(sev string) string {
	switch sev {
	case "critical":
		return sgrCritical
	case "high":
		return sgrHigh
	case "medium":
		return sgrMedium
	case "low":
		return sgrLow
	case "info":
		return sgrInfo
	default:
		return ""
	}
}

// majorMinor is "0.1" for "0.1.0", as in "not assessed by Scan 0.1".
func majorMinor(v string) string {
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return v
	}

	return parts[0] + "." + parts[1]
}

// plural writes n with thousands separators and the singular or plural
// noun; the separator is fixed, never taken from the locale.
func plural(n int, one, many string) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0 && s[i-1] != '-'; i -= 3 {
		s = s[:i] + "," + s[i:]
	}

	if n == 1 {
		return s + " " + one
	}

	return s + " " + many
}

// wrap breaks line at the last space that keeps a part within width
// characters, or hard at width when there is none; continuation lines start
// with cont. Characters are runes; the width of wide characters is not
// measured.
func wrap(line, cont string, width int) []string {
	r := []rune(line)
	c := len([]rune(cont))

	var out []string

	for len(r) > width {
		cut := -1

		for i := width; i > c; i-- {
			if r[i] == ' ' {
				cut = i

				break
			}
		}

		var rest string
		if cut < 0 {
			out = append(out, string(r[:width]))
			rest = string(r[width:])
		} else {
			out = append(out, strings.TrimRight(string(r[:cut]), " "))
			rest = strings.TrimLeft(string(r[cut:]), " ")
		}

		if rest == "" {
			return out
		}

		r = []rune(cont + rest)
	}

	return append(out, string(r))
}
