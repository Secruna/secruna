// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/schema"
)

// The Markdown sample adds suppressed findings, diagnostics, inputs not
// assessed, MCP identities and agent workflows to the table sample.
const (
	sampleMarkdownResult = "testdata/markdown/sample-result.json"
	sampleMarkdownGolden = "testdata/markdown/sample.golden.md"
)

// generatedAt is a fixed generation time; no test reads the clock.
func generatedAt() time.Time { return time.Date(2026, 11, 22, 14, 5, 9, 0, time.UTC) }

func renderMarkdown(t *testing.T, res schema.Result, opts MarkdownOptions) string {
	t.Helper()

	out, err := RenderMarkdown(res, opts)
	if err != nil {
		t.Fatalf("RenderMarkdown: %v", err)
	}

	return string(out)
}

// section returns the text from heading to the next "## " heading.
func section(t *testing.T, text, heading string) string {
	t.Helper()

	_, rest, ok := strings.Cut(text, "\n"+heading+"\n")
	if !ok {
		t.Fatalf("heading %q missing", heading)
	}

	if i := strings.Index(rest, "\n## "); i >= 0 {
		rest = rest[:i]
	}

	return rest
}

// TestMarkdownGolden: criterion 1, the full report of the sample in the
// deterministic variant matches the golden file, and its headings are those
// of ux §5.1 in order.
func TestMarkdownGolden(t *testing.T) {
	t.Parallel()

	got := renderMarkdown(t, loadResult(t, sampleMarkdownResult), MarkdownOptions{GeneratedAt: generatedAt()})
	checkGolden(t, sampleMarkdownGolden, got)

	var headings []string

	for _, line := range strings.Split(got, "\n") {
		if strings.HasPrefix(line, "# ") || strings.HasPrefix(line, "## ") {
			headings = append(headings, line)
		}
	}

	want := []string{
		"# Secruna Scan report", "## Summary", "## Inventory", "## Findings", "## Suppressed findings",
		"## Baselined", "## Could not be read", "## Not assessed", "## Limits of this scan",
	}
	if strings.Join(headings, "\n") != strings.Join(want, "\n") {
		t.Errorf("headings:\n%s\nwant:\n%s", strings.Join(headings, "\n"), strings.Join(want, "\n"))
	}
}

// TestMarkdownTitleLine: the generation time is written only without
// --deterministic; versions, feed date and network use are always written.
func TestMarkdownTitleLine(t *testing.T) {
	t.Parallel()

	res := loadResult(t, sampleMarkdownResult)
	deterministic := renderMarkdown(t, res, MarkdownOptions{GeneratedAt: generatedAt()})

	if strings.Contains(deterministic, "Generated") || strings.Contains(deterministic, "2026-11-22") {
		t.Errorf("deterministic report carries the generation time:\n%s", deterministic)
	}

	var r map[string]any
	if err := json.Unmarshal(res.Run, &r); err != nil {
		t.Fatal(err)
	}

	r["deterministic"] = false
	res.Run, _ = json.Marshal(r)

	got := renderMarkdown(t, res, MarkdownOptions{GeneratedAt: generatedAt()})
	if !strings.Contains(got, "\nGenerated 2026-11-22 14:05 UTC · Secruna 0.1.0 · rules 2026.11 · known-bad feed 2026-11-01 · no network used\n") {
		t.Errorf("title line missing:\n%s", got[:min(len(got), 300)])
	}
}

// TestMarkdownNetworkEvidence: only an explicit false supports the title's
// no-network statement; missing evidence and missing hosts remain visible.
func TestMarkdownNetworkEvidence(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, run, want string
		invalid         bool
	}{
		{"absent", `{}`, "network use: not assessed", false},
		{"null", `{"network_used":null}`, "network use: not assessed", false},
		{"explicit false", `{"network_used":false}`, "no network used", false},
		{"hosts absent", `{"network_used":true}`, "network used: hosts not recorded", false},
		{"hosts null", `{"network_used":true,"network_hosts":null}`, "network used: hosts not recorded", false},
		{"hosts empty", `{"network_used":true,"network_hosts":[]}`, "network used: hosts not recorded", false},
		{"hosts recorded", `{"network_used":true,"network_hosts":["example.com","feed.test"]}`, "network used: example.com, feed.test", false},
		{"hosts escaped", `{"network_used":true,"network_hosts":["<script>|[x](https://example.com)"]}`, `network used: \<script\>\|\[x\](https&#58;//example.com)`, false},
		{"invalid flag", `{"network_used":"false"}`, "", true},
		{"invalid hosts", `{"network_used":true,"network_hosts":"example.com"}`, "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			res := loadResult(t, sampleMarkdownResult)
			res.Run = json.RawMessage(tc.run)
			out, err := RenderMarkdown(res, MarkdownOptions{})
			if tc.invalid {
				if !errors.Is(err, ErrInvalid) || out != nil {
					t.Fatalf("got error %v and %d output bytes; want ErrInvalid and no output", err, len(out))
				}

				return
			}
			if err != nil {
				t.Fatal(err)
			}

			lines := strings.Split(string(out), "\n")
			if len(lines) < 3 {
				t.Fatal("report title missing")
			}

			const prefix = "Secruna 0.1.0 · rules 2026.11 · known-bad feed 2026-11-01 · "
			if diff := cmp.Diff(prefix+tc.want, lines[2]); diff != "" {
				t.Errorf("title (-want +got):\n%s", diff)
			}
		})
	}
}

// TestMarkdownStaleFeed: a feed older than 30 days at the generation time
// gives a warning line under the title; a fresh feed gives none.
func TestMarkdownStaleFeed(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, published string
		wantWarning     bool
	}{
		{"fresh", "2026-11-01T00:00:00.000Z", false},
		{"stale", "2026-10-01T00:00:00.000Z", true},
		{"unparsable date", "yesterday", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			res := loadResult(t, sampleMarkdownResult)
			res.Run = json.RawMessage(`{"deterministic":false,"network_used":false}`)
			res.Tool = json.RawMessage(fmt.Sprintf(`{"name":"secruna","version":"0.1.0","rules_version":"2026.11","rules_count":45,`+
				`"feed":{"feed_version":3,"published_at":%q,"source":"embedded","entries":120}}`, tc.published))

			got := renderMarkdown(t, res, MarkdownOptions{GeneratedAt: generatedAt()})
			lines := strings.Split(got, "\n")
			warned := len(lines) > 3 && strings.HasPrefix(lines[3], "> **Warning:** the known-bad feed")

			if warned != tc.wantWarning {
				t.Errorf("warning line = %v, want %v:\n%s", warned, tc.wantWarning, strings.Join(lines[:min(len(lines), 6)], "\n"))
			}
		})
	}
}

// TestMarkdownASITable: criterion 2, ten rows, "not assessed by Scan
// <version>" for categories without rules, and the partial status.
func TestMarkdownASITable(t *testing.T) {
	t.Parallel()

	got := section(t, renderMarkdown(t, loadResult(t, sampleMarkdownResult), MarkdownOptions{}), "## Summary")

	var rows []string

	for _, line := range strings.Split(got, "\n") {
		if strings.HasPrefix(line, "| ASI") {
			rows = append(rows, line)
		}
	}

	if len(rows) != asiCount {
		t.Fatalf("ASI rows = %d, want %d:\n%s", len(rows), asiCount, got)
	}

	for i, row := range rows {
		if !strings.HasPrefix(row, fmt.Sprintf("| ASI%02d ", i+1)) {
			t.Errorf("row %d out of order: %s", i, row)
		}
	}

	for _, want := range []string{
		"| ASI07 Insecure Inter-Agent Communication | not assessed by Scan 0.1.0 |",
		"| ASI08 Cascading Failures | not assessed by Scan 0.1.0 |",
		"| ASI10 Rogue Agents | not assessed by Scan 0.1.0 |",
		"| ASI05 Unexpected Code Execution | 2 (partially assessed; not assessed: SCN-303) |",
		"| ASI04 Agentic Supply Chain Vulnerabilities | 3 |",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("ASI table lacks %q", want)
		}
	}
}

// TestMarkdownASIUnknownStatus: a category absent from the coverage or with
// an unknown status is never shown with a count as if assessed.
func TestMarkdownASIUnknownStatus(t *testing.T) {
	t.Parallel()

	res := loadResult(t, sampleMarkdownResult)
	res.Coverage = json.RawMessage(`{"ASI01":{"name":"ASI01","status":"unknown","findings":0,"rules":["SCN-704"],"rules_not_assessed":[]}}`)

	got := section(t, renderMarkdown(t, res, MarkdownOptions{}), "## Summary")
	for _, want := range []string{
		"| ASI01 Agent Goal Hijack | not assessed (rules present) |",
		"| ASI09 Human-Agent Trust Exploitation | not assessed by Scan 0.1.0 |",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("ASI table lacks %q:\n%s", want, got)
		}
	}
}

// pipeCount counts the cell separators of a table row: pipes not preceded
// by a backslash escape.
func pipeCount(line string) int {
	n := 0

	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\\':
			i++
		case '|':
			n++
		}
	}

	return n
}

// checkTables fails when a row of a table has a different number of cells
// than its header row, or a header has no delimiter row.
func checkTables(t *testing.T, text string) {
	t.Helper()

	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		if !strings.HasPrefix(lines[i], "|") {
			continue
		}

		header := pipeCount(lines[i])
		if i+1 >= len(lines) || !strings.HasPrefix(lines[i+1], "|---") || pipeCount(lines[i+1]) != header {
			t.Errorf("line %d: table header without a matching delimiter row: %q", i+1, lines[i])
		}

		for i++; i < len(lines) && strings.HasPrefix(lines[i], "|"); i++ {
			if pipeCount(lines[i]) != header {
				t.Errorf("line %d: %d separators, header has %d: %q", i+1, pipeCount(lines[i]), header, lines[i])
			}
		}
	}
}

// TestMarkdownHostileContent: escaping (the reparse with a Markdown
// parser is not part of this test) and SEC-14. A message,
// a suppression reason, a server name and a workflow path from a scanned
// file carry pipes, backticks, <script> and link syntax; each renders as
// escaped text and no table gains or loses a cell.
func TestMarkdownHostileContent(t *testing.T) {
	t.Parallel()

	const hostile = "a | b `code` <script>alert(1)</script> [click](https://evil.test) ![i](https://evil.test/i.png)"

	res := loadResult(t, sampleMarkdownResult)
	res.Findings[0].Message = hostile
	res.Findings[0].Location.Path = "dir|x/`f`.yml"
	res.Suppressed[0].Suppression.Reason = hostile

	var inv map[string]any
	if err := json.Unmarshal(res.Inventory, &inv); err != nil {
		t.Fatal(err)
	}

	inv["mcp_servers"].([]any)[0].(map[string]any)["name"] = hostile
	inv["workflows"].([]any)[0].(map[string]any)["path"] = hostile
	res.Inventory, _ = json.Marshal(inv)

	got := renderMarkdown(t, res, MarkdownOptions{})
	checkTables(t, got)
	if !strings.Contains(got, "- Where: ``dir|x/`f`.yml:21``") {
		t.Error("hostile finding location was not enclosed in a code span")
	}

	const escaped = `a \| b \` + "`code\\`" + ` \<script\>alert(1)\</script\> \[click\](https&#58;//evil.test) \!\[i\](https&#58;//evil.test/i.png)`
	if n := strings.Count(got, escaped); n != 3 {
		t.Errorf("escaped hostile value appears %d times, want 3 (message, reason, server); want %s", n, escaped)
	}

	const workflow = "``a \\| b `code` <script>alert(1)</script> [click](https://evil.test) ![i](https://evil.test/i.png)``"
	if !strings.Contains(got, "| "+workflow+" |") {
		t.Error("hostile workflow path was not enclosed in a code span")
	}
	// Raw markup is literal only in these exact, separately checked spans.
	got = strings.ReplaceAll(got, workflow, "")
	got = strings.ReplaceAll(got, "``dir|x/`f`.yml:21``", "")
	for _, unsafe := range []string{"<script>", "`code`", "a | b", "[click](", "![i](", "https://evil.test", "dir|x/`f`.yml"} {
		if strings.Contains(got, unsafe) {
			t.Errorf("unescaped hostile content %q", unsafe)
		}
	}
}

// TestMarkdownHostileFixture: SEC-14, the shared hostile-names result
// renders with no control character, no raw angle bracket from scanned
// content and every table intact; long values are cut.
func TestMarkdownHostileFixture(t *testing.T) {
	t.Parallel()

	got := renderMarkdown(t, loadResult(t, hostileResult), MarkdownOptions{})
	checkTables(t, got)

	for _, r := range got {
		if r < 0x20 && r != '\n' || r >= 0x7f && r <= 0x9f || r == 0x202e || r == 0x200b || r == 0xfeff {
			t.Fatalf("control or invisible character U+%04X in the Markdown", r)
		}
	}

	// The visible cut …[+N] is escaped like the rest of the value.
	if !strings.Contains(got, `…\[+`) {
		t.Error("no value was cut at 512 characters")
	}
}

// TestMarkdownWhy: the Why line names secruna rules show only for a rule of
// the embedded catalogue, whose rationale that command prints. A custom rule
// is unknown to the command, so its line points at the rule file.
func TestMarkdownWhy(t *testing.T) {
	t.Parallel()

	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}

	all := loadResult(t, sampleMarkdownResult)
	finding := all.Findings[0]
	all.Findings = nil
	for _, r := range set {
		if r.Description.Rationale == "" {
			t.Errorf("the catalogue has no rationale for %s", r.ID)
		}
		finding.RuleID = r.ID
		all.Findings = append(all.Findings, finding)
	}
	if len(all.Findings) == 0 {
		t.Fatal("empty catalogue")
	}
	text := renderMarkdown(t, all, MarkdownOptions{})
	for _, r := range set {
		if want := "- Why: the rationale of " + r.ID + " is shown by secruna rules show " + r.ID + "\n"; !strings.Contains(text, want) {
			t.Errorf("line %q missing", want)
		}
	}

	for name, tc := range map[string]struct {
		id     string
		custom bool
		shown  string
	}{
		"custom rule":                     {"ACME-001", true, "ACME-001"},
		"custom flag absent":              {"ACME-001", false, "ACME-001"},
		"custom rule with a catalogue id": {"SCN-501", true, "SCN-501"},
		"custom rule id with markup":      {"A|<b>", true, `A\|\<b\>`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			res := loadResult(t, sampleMarkdownResult)
			res.Findings = res.Findings[:1]
			res.Findings[0].RuleID, res.Findings[0].Custom = tc.id, tc.custom

			got := section(t, renderMarkdown(t, res, MarkdownOptions{}), "## Findings")
			want := "- Why: the rationale of " + tc.shown + " is in the custom rule file that defines it\n"
			if !strings.Contains(got, want) || strings.Contains(got, "secruna rules show") {
				t.Errorf("want %q and no secruna rules show in:\n%s", want, got)
			}
		})
	}
}

// TestMarkdownSuppressed: criterion 4, suppressed findings with rule,
// location, reason and expiry.
func TestMarkdownSuppressed(t *testing.T) {
	t.Parallel()

	got := section(t, renderMarkdown(t, loadResult(t, sampleMarkdownResult), MarkdownOptions{}), "## Suppressed findings")

	const row = "| SCN-502 | `.cursor/mcp.json:3` | internal mirror pins the package \\| reviewed by Alice | 2027-01-31 |"
	if !strings.Contains(got, row) {
		t.Errorf("suppressed row missing; want %s in:\n%s", row, got)
	}

	res := loadResult(t, sampleMarkdownResult)
	res.Suppressed[0].Suppression.Expires = ""

	got = section(t, renderMarkdown(t, res, MarkdownOptions{}), "## Suppressed findings")
	if !strings.Contains(got, "| reviewed by Alice | never |") {
		t.Errorf("suppression without expiry not shown as never:\n%s", got)
	}
}

// TestMarkdownInventory: MCP servers carry the short launch identity, sl1:
// and 12 characters, never the full one; workflows list their agent jobs.
func TestMarkdownInventory(t *testing.T) {
	t.Parallel()

	got := section(t, renderMarkdown(t, loadResult(t, sampleMarkdownResult), MarkdownOptions{}), "## Inventory")

	for _, want := range []string{
		"| docs | Claude Code | project | github.com/acme/app | stdio | `npx` | no | sl1:3f9a0c1b2d4e |",
		"| search | Cursor | project | github.com/acme/app | http | https&#58;//mcp.example.com | unknown | sl1:0123456789ab |",
		"| `.github/workflows/claude-review.yml` | github.com/acme/app | pull\\_request\\_target | review: anthropics/claude-code-action |",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("inventory lacks %q:\n%s", want, got)
		}
	}

	if strings.Contains(got, "sl1:3f9a0c1b2d4e5") {
		t.Error("inventory carries the full launch identity")
	}
}

// TestMarkdownLimits: criterion 5, the limits block carries each sentence
// of scan-engine §6.2.
func TestMarkdownLimits(t *testing.T) {
	t.Parallel()

	got := section(t, renderMarkdown(t, loadResult(t, sampleMarkdownResult), MarkdownOptions{}), "## Limits of this scan")

	for _, want := range []string{
		"This scan reads configuration at rest only",
		"No MCP server was contacted unless introspection ran.",
		"No secret was validated",
		"Remote composite actions and reusable workflows were not fetched.",
		"Variables from a different shell environment may relocate configuration",
		"Cursor IDE application state, MDM and registry policy sources were not read.",
		"A clean report is not a guarantee of absence of issues.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("limits lack %q:\n%s", want, got)
		}
	}
}

// TestMarkdownNotAssessedAndUnread: diagnostics of class error and warning
// are listed, info is not; ASI categories without rules, inputs not
// assessed and the scope not scanned are listed.
func TestMarkdownNotAssessedAndUnread(t *testing.T) {
	t.Parallel()

	text := renderMarkdown(t, loadResult(t, sampleMarkdownResult), MarkdownOptions{})
	unread := section(t, text, "## Could not be read")

	for _, want := range []string{"`.codex/config.toml:7` | error | expected '=' after key", "`.cursor/rules/big.mdc` | warning |"} {
		if !strings.Contains(unread, want) {
			t.Errorf("could-not-be-read lacks %q:\n%s", want, unread)
		}
	}

	if strings.Contains(unread, "informational") {
		t.Error("an info diagnostic is listed as could not be read")
	}

	na := section(t, text, "## Not assessed")
	for _, want := range []string{
		"ASI categories without rules in Scan 0.1.0: ASI07, ASI08, ASI10",
		"| SCN-303 | ASI05 | github.com/acme/app | `.codex/config.toml` | input\\_unparsed | configuration did not parse |",
		"Scopes not scanned: user",
	} {
		if !strings.Contains(na, want) {
			t.Errorf("not assessed lacks %q:\n%s", want, na)
		}
	}
}

// TestMarkdownFailsClosed: a member that does not decode is ErrInvalid and
// no output; an incomplete run is never written as complete.
func TestMarkdownFailsClosed(t *testing.T) {
	t.Parallel()

	for _, member := range []string{"tool", "run", "inventory", "coverage", "summary", "baselined"} {
		res := loadResult(t, sampleMarkdownResult)

		switch member {
		case "tool":
			res.Tool = json.RawMessage(`null`)
		case "run":
			res.Run = json.RawMessage(`[]`)
		case "inventory":
			res.Inventory = nil
		case "coverage":
			res.Coverage = json.RawMessage(`"x"`)
		case "summary":
			res.Summary = json.RawMessage(`{`)
		case "baselined":
			res.Baselined = json.RawMessage(`null`)
		}

		out, err := RenderMarkdown(res, MarkdownOptions{})
		if !errors.Is(err, ErrInvalid) || out != nil {
			t.Errorf("%s: err = %v, output %d bytes; want ErrInvalid and none", member, err, len(out))
		}
	}

	res := loadResult(t, sampleMarkdownResult)
	res.Run = json.RawMessage(`{"scope":"all","complete":false,"incomplete_reason":"time limit reached","units":1}`)

	got := renderMarkdown(t, res, MarkdownOptions{})
	if !strings.Contains(got, "scan incomplete: time limit reached") || strings.Contains(got, "scan complete") {
		t.Errorf("incomplete run not stated:\n%s", section(t, got, "## Summary"))
	}
}

// TestMarkdownAutolinks covers GFM URL, www and email autolink triggers.
// Validation with an independent Markdown parser is not part of this test.
func TestMarkdownAutolinks(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ input, want string }{
		{"https://evil.test", "https&#58;//evil.test"},
		{"HTTP://evil.test", "HTTP&#58;//evil.test"},
		{"www.evil.test", "www&#46;evil.test"},
		{"www.www.evil.test", "www&#46;www&#46;evil.test"},
		{"alice@example.com", "alice&#64;example.com"},
	} {
		t.Run(tc.input, func(t *testing.T) {
			got := md(tc.input)
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("escaped link (-want +got):\n%s", diff)
			}
			if html.UnescapeString(got) != tc.input {
				t.Error("escaped link changed the displayed text")
			}
		})
	}
}

// checkEscaped fails when the output of md for input has Markdown syntax
// that is not escaped, an autolink trigger or a line break, or when the text
// it displays is not the neutralised input. It undoes the escaping itself, so
// that it does not depend on how md is written.
func checkEscaped(t *testing.T, input string) {
	t.Helper()

	got := md(input)

	var shown strings.Builder

	for i := 0; i < len(got); i++ {
		c := got[i]

		switch {
		case c == '\\' && i+1 < len(got) && strings.IndexByte("\\`*_[]<>|#!~&", got[i+1]) >= 0:
			i++
			shown.WriteByte(got[i])
		case c == '&':
			// The only bare ampersands are the references that md writes.
			ref := got[i:min(len(got), i+len("&#58;"))]
			if ref != "&#58;" && ref != "&#46;" && ref != "&#64;" {
				t.Fatalf("md(%q) = %q: bare ampersand at byte %d", input, got, i)
			}

			shown.WriteString(html.UnescapeString(ref))

			i += len(ref) - 1
		case strings.IndexByte("`*_[]<>|#!~@\n\r", c) >= 0:
			t.Fatalf("md(%q) = %q: unescaped %q at byte %d", input, got, c, i)
		default:
			shown.WriteByte(c)
		}
	}

	if lower := strings.ToLower(got); strings.Contains(lower, "://") || strings.Contains(lower, "www.") {
		t.Fatalf("md(%q) = %q: autolink trigger left", input, got)
	}

	if want := SanitiseTerminal(input); shown.String() != want {
		t.Fatalf("md(%q) displays %q, want %q", input, shown.String(), want)
	}
}

// TestMarkdownEscapeProperty (SEC-14): for every sequence of up to three
// syntax tokens, and for values around the length cut, no Markdown syntax
// stays active and the displayed text is unchanged. The sequences are
// enumerated, so the test needs no randomness.
func TestMarkdownEscapeProperty(t *testing.T) {
	t.Parallel()

	tokens := []string{
		"\\", "`", "*", "_", "[", "]", "<", ">", "|", "#", "!", "~", "&", "@", ":", "//", "www", "WwW", ".",
		"&#58;", "\n", "\x1b", "\u202e", "\xff", "é", "a",
	}

	var extend func(prefix string, left int)

	extend = func(prefix string, left int) {
		checkEscaped(t, prefix)

		if left == 0 {
			return
		}

		for _, token := range tokens {
			extend(prefix+token, left-1)
		}
	}
	extend("", 3)

	for _, token := range tokens {
		for n := maxValueChars - 8; n <= maxValueChars+1; n++ {
			checkEscaped(t, strings.Repeat("a", n)+strings.Repeat(token, 9))
		}
	}
}

func TestMarkdownCoverageStates(t *testing.T) {
	t.Parallel()
	for _, status := range []string{"not_assessed", "unknown", ""} {
		t.Run(status, func(t *testing.T) {
			res := loadResult(t, sampleMarkdownResult)
			res.Coverage = json.RawMessage(fmt.Sprintf(`{"ASI01":{"status":%q,"rules":["SCN-704"]},"ASI02":{"status":%q,"rules":[]}}`, status, status))
			got := section(t, renderMarkdown(t, res, MarkdownOptions{}), "## Summary")
			for _, want := range []string{
				"| ASI01 Agent Goal Hijack | not assessed (rules present) |",
				"| ASI02 Tool Misuse | not assessed by Scan 0.1.0 |",
			} {
				if !strings.Contains(got, want) {
					t.Errorf("missing %q", want)
				}
			}
		})
	}
}

func TestMarkdownFeedDates(t *testing.T) {
	t.Parallel()
	for _, entries := range []int{0, 120} {
		for _, published := range []string{"2026-11-01T00:00:00.000Z", "", "yesterday"} {
			res := loadResult(t, sampleMarkdownResult)
			res.Tool = json.RawMessage(fmt.Sprintf(`{"version":"0.1.0","feed":{"feed_version":1,"entries":%d,"published_at":%q}}`, entries, published))
			got := renderMarkdown(t, res, MarkdownOptions{})
			want := "known-bad feed (date unknown)"
			if strings.HasPrefix(published, "2026-") {
				want = "known-bad feed 2026-11-01"
			}
			if !strings.Contains(strings.Split(got, "\n")[2], want) {
				t.Errorf("entries %d date %q: missing title %q", entries, published, want)
			}
		}
	}
}

func TestMarkdownStalenessReference(t *testing.T) {
	t.Parallel()
	for _, flag := range []string{"", `,"stale":true`, `,"stale":false`} {
		res := loadResult(t, sampleMarkdownResult)
		res.Tool = json.RawMessage(`{"version":"0.1.0","feed":{"feed_version":1,"published_at":"2026-11-01T00:00:00.000Z","entries":120` + flag + `}}`)
		first := renderMarkdown(t, res, MarkdownOptions{GeneratedAt: generatedAt()})
		for _, at := range []time.Time{generatedAt().AddDate(1, 0, 0), {}} {
			got := renderMarkdown(t, res, MarkdownOptions{GeneratedAt: at})
			if diff := cmp.Diff(first, got); diff != "" {
				t.Errorf("deterministic output changed with generation time:\n%s", diff)
			}
		}
		if flag == "" && !strings.Contains(first, "feed staleness: not assessed") {
			t.Error("missing feed-staleness evidence was hidden")
		}
	}
	res := loadResult(t, sampleMarkdownResult)
	res.Run = json.RawMessage(`{"deterministic":false}`)
	if got := renderMarkdown(t, res, MarkdownOptions{}); !strings.Contains(got, "feed staleness: not assessed") {
		t.Error("missing generation time silently hid feed staleness")
	}
}

func TestMarkdownSeverityRows(t *testing.T) {
	t.Parallel()
	got := section(t, renderMarkdown(t, loadResult(t, sampleMarkdownResult), MarkdownOptions{}), "## Summary")
	for _, status := range []string{"suppressed", "baselined"} {
		if strings.Contains(got, "| "+status+" |") {
			t.Errorf("%s is not a severity", status)
		}
	}
}

func TestMarkdownOutlineMetadata(t *testing.T) {
	t.Parallel()
	res := loadResult(t, sampleMarkdownResult)
	res.Units = json.RawMessage(`[{"id":"github.com/acme/app","kind":"repository","head_commit":"4f2c1d9000000000000000000000000000000000000"}]`)
	res.Inventory = json.RawMessage(`{"workflows":[{"path":"workflow.yml","triggers":["push"],"agent_jobs":[{"job":"review","agents":["acme/agent"],"permissions":{"issues":"write","contents":"read"}},{"job":"check","agents":["acme/agent"],"permissions":"read-all"},{"job":"unknown","agents":[]}]}]}`)
	res.Baselined = json.RawMessage(`{"count":3,"by_severity":{"critical":0,"high":2,"medium":1,"low":0,"info":0}}`)
	got := renderMarkdown(t, res, MarkdownOptions{})
	for _, want := range []string{
		"Scope: 1 repository (github.com/acme/app @ 4f2c1d9)",
		"| Workflow | Unit | Triggers | Agent jobs | Permissions |",
		"review: contents: read, issues: write; check: read-all; unknown: not recorded",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("outline lacks %q", want)
		}
	}
	baseline := section(t, got, "## Baselined")
	for _, want := range []string{"3 findings are baselined.", "| critical | 0 |", "| high | 2 |", "| medium | 1 |", "| low | 0 |", "| info | 0 |"} {
		if !strings.Contains(baseline, want) {
			t.Errorf("baselined lacks %q", want)
		}
	}
	checkTables(t, got)
}

func TestMarkdownMissingBaselineCounts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ input, want string }{
		{`{"count":0}`, "| high | 0 |"},
		{`{"count":1}`, "| high | not recorded |"},
		{`{"count":1,"by_severity":{"low":1}}`, "| high | not recorded |"},
	} {
		res := loadResult(t, sampleMarkdownResult)
		res.Baselined = json.RawMessage(tc.input)
		got := section(t, renderMarkdown(t, res, MarkdownOptions{}), "## Baselined")
		if !strings.Contains(got, tc.want) {
			t.Errorf("%s: missing %q", tc.input, tc.want)
		}
	}
}

func TestMarkdownOutlineMetadataEscaping(t *testing.T) {
	t.Parallel()
	res := loadResult(t, sampleMarkdownResult)
	res.Units = json.RawMessage(`[{"id":"acme","kind":"repository","head_commit":"<x>|bad"}]`)
	res.Inventory = json.RawMessage(`{"workflows":[{"agent_jobs":[{"job":"a|b","permissions":{"<scope>":"[write](https://evil.test)"}}]}]}`)
	got := renderMarkdown(t, res, MarkdownOptions{})
	for _, want := range []string{`acme @ \<x\>\|bad`, `a\|b: \<scope\>: \[write\](https&#58;//evil.test)`} {
		if !strings.Contains(got, want) {
			t.Errorf("missing escaped metadata %q", want)
		}
	}
	checkTables(t, got)
	res.Inventory = json.RawMessage(`{"workflows":[{"agent_jobs":[{"permissions":["write"]}]}]}`)
	out, err := RenderMarkdown(res, MarkdownOptions{})
	if !errors.Is(err, ErrInvalid) || out != nil {
		t.Errorf("invalid permissions: error %v, %d output bytes", err, len(out))
	}
}

func TestMarkdownLeadingListMarkers(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ input, want string }{
		{"- item", `\- item`},
		{"+ item", `\+ item`},
		{"1. item", `1\. item`},
		{"12) item", `12\) item`},
		{"   - item", `   \- item`},
		{"  123. item", `  123\. item`},
		{"\x1b+ item", `\+ item`},
		{"word - item", "word - item"},
		{"v1.2", "v1.2"},
		{"0.1.0", "0.1.0"},
		{"123456789. item", `123456789\. item`},
		{"1234567890. item", "1234567890. item"},
	} {
		t.Run(tc.input, func(t *testing.T) {
			if diff := cmp.Diff(tc.want, md(tc.input)); diff != "" {
				t.Errorf("list marker (-want +got):\n%s", diff)
			}
		})
	}
}

// Expected fences are written independently, including GFM's table-pipe
// escape and the padding that keeps boundary backticks inside a code span.
func TestMarkdownCommandCodeSpans(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, input, want string }{
		{"plain", "npx", "`npx`"},
		{"backticks", "a`b``c", "```a`b``c```"},
		{"boundary backticks", "`cmd`", "`` `cmd` ``"},
		{"only backticks", "```", "```` ``` ````"},
		{"spaces", " cmd ", "`  cmd  `"},
		{"only spaces", "  ", "`  `"},
		{"markup", "<script>[x](https://evil.test)&amp;_*", "`<script>[x](https://evil.test)&amp;_*`"},
		{"pipe", "a|b", "`a\\|b`"},
		{"backslash pipe", `a\|b`, "`a\\\\|b`"},
		{"controls", "a\x1b\n\u202eb", "`a\\n\\u{202E}b`"},
		{"long", strings.Repeat("x", 513), "`" + strings.Repeat("x", 512) + "…[+1]`"},
		{"absent", "", "—"},
		{"only controls", "\x1b\x07", "—"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := loadResult(t, sampleMarkdownResult)
			res.Inventory = json.RawMessage(recordJSON(t, map[string]any{"mcp_servers": []map[string]string{{"name": "acme", "command": tc.input}}}))
			got := section(t, renderMarkdown(t, res, MarkdownOptions{}), "## Inventory")
			want := "| acme | — | — | — | — | " + tc.want + " | unknown | unknown |"
			if !strings.Contains(got, want) {
				t.Errorf("command row missing %q in:\n%s", want, got)
			}
		})
	}
}

func TestMarkdownPathCodeSpans(t *testing.T) {
	t.Parallel()
	res := loadResult(t, sampleMarkdownResult)
	const path = "dir|x/`f`.yml"
	res.Inventory = json.RawMessage(recordJSON(t, map[string]any{
		"clients":   []map[string]any{{"client": "codex", "config_files": []string{path, "other.yml"}}},
		"workflows": []map[string]any{{"path": path}},
	}))
	res.Findings[0].Location = schema.Location{Path: path, StartLine: 3}
	res.Suppressed[0].Finding.Location = schema.Location{Path: path, StartLine: 4}
	res.Diagnostics = []schema.Diagnostic{{Path: path, Class: "error", Line: 5, Message: "not read"}}
	res.NotAssessed = []schema.NotAssessed{{Path: path, Reason: "input_unparsed"}}
	got := renderMarkdown(t, res, MarkdownOptions{})
	for _, want := range []string{
		"| ``dir\\|x/`f`.yml``, `other.yml` |",
		"| ``dir\\|x/`f`.yml`` | — | — |",
		"- Where: ``dir|x/`f`.yml:3`` · unit",
		"| ``dir\\|x/`f`.yml:4`` |",
		"| ``dir\\|x/`f`.yml:5`` | error | not read |",
		"| ``dir\\|x/`f`.yml`` | input\\_unparsed |",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing path code span %q", want)
		}
	}
	checkTables(t, got)
}

func TestMarkdownMultiUnitInventory(t *testing.T) {
	t.Parallel()
	res := loadResult(t, sampleMarkdownResult)
	res.Units = json.RawMessage(`[{"id":"acme/api","kind":"repository"},{"id":"acme/web","kind":"repository"}]`)
	res.Inventory = json.RawMessage(`{
		"mcp_servers":[
			{"name":"docs","client":"codex","scope":"project","unit":"acme/api","transport":"stdio","command":"npx"},
			{"name":"docs","client":"codex","scope":"project","unit":"acme/web","transport":"stdio","command":"npx"}],
		"workflows":[
			{"unit":"acme/api","path":"workflow.yml","triggers":["push"]},
			{"unit":"acme/web","path":"workflow.yml","triggers":["push"]}]}`)
	got := section(t, renderMarkdown(t, res, MarkdownOptions{}), "## Inventory")
	checkGolden(t, "testdata/markdown/multi-unit-inventory.golden.md", strings.TrimSpace(got)+"\n")
	checkTables(t, got)

	res.Inventory = json.RawMessage(strings.ReplaceAll(string(res.Inventory), "acme/api", "acme/|[api](https://evil.test)"))
	got = section(t, renderMarkdown(t, res, MarkdownOptions{}), "## Inventory")
	if n := strings.Count(got, `| acme/\|\[api\](https&#58;//evil.test) |`); n != 2 {
		t.Errorf("escaped unit appears %d times, want 2", n)
	}
	checkTables(t, got)
}
