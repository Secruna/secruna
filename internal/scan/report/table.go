// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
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
	units     []unitJSON
	inventory inventoryJSON
	coverage  map[string]CoverageEntry
	summary   summaryJSON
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
	if len(res.Findings) == 0 && len(inv.Clients) == 0 && len(inv.MCPServers) == 0 && len(inv.Workflows) == 0 {
		t.scanned(d, res.Diagnostics)
		t.add("No agent configuration found.", "")
		t.add("Checked  "+checkedPaths, labelIndent)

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

	hidden := d.summary.Hidden + len(res.Findings) - len(shown)
	t.add("Summary   "+summaryLine(d.summary, opts.ShowInfo, hidden), findingIndent)
	t.owasp(d.coverage, d.tool.Version)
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
	t.add("Scanned  "+strings.Join(ids, "  ")+"  ("+strings.Join(kinds, ", ")+")", labelIndent)

	if !d.run.Complete {
		reason := SanitiseTerminal(d.run.IncompleteReason)
		if reason == "" {
			reason = "reason not given"
		}

		t.add("Incomplete "+reason, labelIndent)
	}

	unread := 0

	for _, dg := range diags {
		if dg.Class == "error" {
			unread++
		}
	}

	if unread > 0 {
		t.add("Unread   "+plural(unread, "file", "files")+" could not be read; details: --output md=report.md", labelIndent)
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

func (t *table) owasp(cov map[string]CoverageEntry, version string) {
	var assessed, notAssessed []string

	for i := 1; i <= asiCount; i++ {
		id := fmt.Sprintf("ASI%02d", i)
		e := cov[id]

		switch e.Status {
		case "assessed":
			assessed = append(assessed, fmt.Sprintf("%s %d", id, e.Findings))
		case "partially_assessed":
			assessed = append(assessed, fmt.Sprintf("%s %d (partial)", id, e.Findings))
		default: // not_assessed, absent or unknown: never shown as assessed
			notAssessed = append(notAssessed, id)
		}
	}

	line := "OWASP     " + strings.Join(assessed, " · ")
	if len(notAssessed) > 0 {
		na := strings.Join(notAssessed, ", ") + ": not assessed by Scan " + majorMinor(SanitiseTerminal(version))
		if len(assessed) > 0 {
			t.add(line, findingIndent)
			line = findingIndent
		}

		line += na
	}

	t.add(line, findingIndent)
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

// clientNames are the display names of the client ids of the inventory.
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
