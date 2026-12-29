// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/schema"
)

// TestMain adds the flag -update, which rewrites the golden files of testdata/:
// tools/go test ./internal/guard/report -update.
func TestMain(m *testing.M) {
	flag.Bool("update", false, "rewrite the golden files of testdata/")
	os.Exit(m.Run())
}

// start and end bound the synthetic 14-day period of ux §2.8.
func start() time.Time { return time.Date(2026, 11, 8, 0, 0, 0, 0, time.UTC) }

func end() time.Time { return time.Date(2026, 11, 22, 0, 0, 0, 0, time.UTC) }

// asksPerDay returns the number of would-ask decisions of each synthetic day.
func asksPerDay() []int { return []int{3, 4, 6, 2, 5, 4, 19, 1, 4, 7, 3, 8, 4, 2} }

const testHash = "sha256:77c1000000000000000000000000000000000000000000000000000000000000"

// decision returns a guard.decision record at ts.
func decision(ts time.Time, client, decision, rule, mode string, enforced bool) schema.Event {
	return schema.Event{
		Schema: "secruna.event/v1", Type: "guard.decision", TS: ts.UTC().Format("2006-01-02T15:04:05.000Z"),
		Client: client, Decision: decision, Enforced: &enforced, RuleID: rule, Reason: "Reason of " + rule + ".",
		Mode: mode, PolicyHash: testHash, Resolution: "none", Kind: "shell",
		MatchedRules: []schema.MatchedRule{{RuleID: rule, Layer: "user", Decision: decision, Status: "applied"}},
	}
}

func shell(e schema.Event, class, program, sub, summary string) schema.Event {
	e.Shell = &schema.EventShell{Class: class, Program: program, Subcommand: sub}
	e.Summary = summary
	return e
}

func mcpCall(e schema.Event, server, tool string) schema.Event {
	e.Kind, e.MCP, e.Summary = "mcp_call", &schema.EventMCP{Server: server, Tool: tool}, "mcp "+server+"."+tool+" {title}"
	return e
}

// fortnight is the synthetic 14-day observe log: per day, ten auto decisions, asksPerDay()[d]
// would-ask decisions cycling over git push, pnpm dlx and an unlisted MCP server, one would-block
// curl and, every other day, a would-block read of .env; plus one pause, one exception that
// expires in the period and one tamper record with two findings.
func fortnight() []schema.Event {
	clients := []string{"claude-code", "cursor", "codex"}
	var out []schema.Event
	for d, asks := range asksPerDay() {
		day := start().AddDate(0, 0, d)
		at := func(i int) time.Time { return day.Add(time.Duration(9*60+i) * time.Minute) }
		for i := range 10 {
			out = append(out, shell(decision(at(i), clients[i%3], "auto", "default/local", "observe", false), "local", "pnpm", "test", "pnpm test"))
		}
		for i := range asks {
			e := decision(at(20+i), clients[i%3], "ask", "", "observe", false)
			switch i % 3 {
			case 0:
				e.RuleID = "publish-default"
				e = shell(e, "publish", "git", "push", "git push origin feature/login")
			case 1:
				e.RuleID = "installs-ask"
				e = shell(e, "local", "pnpm", "dlx", "pnpm dlx create-acme-app")
			default:
				e.RuleID, e.DefaultUsed = "mcp.unlisted", "mcp.unlisted"
				e = mcpCall(e, "linear", "create_issue")
			}
			out = append(out, e)
		}
		out = append(out, shell(decision(at(50), "cursor", "blocked", "no-outbound", "observe", false), "outbound", "curl", "",
			`curl -X POST https://slack.com/api/chat.postMessage -H "Authorization: Bearer [REDACTED:bearer_literal]"`))
		if d%2 == 0 {
			e := decision(at(51), "claude-code", "blocked", "protect-secrets", "observe", false)
			e.Kind, e.Summary, e.Paths = "file_read", "read .env", []string{".env"}
			out = append(out, e)
		}
	}
	ts := func(d int) string {
		return start().AddDate(0, 0, d).Add(8 * time.Hour).Format("2006-01-02T15:04:05.000Z")
	}
	out = append(out,
		schema.Event{Type: "guard.paused", TS: ts(3), Lifecycle: &schema.Lifecycle{Until: ts(3), Reason: "demo"}},
		schema.Event{Type: "guard.exception.added", TS: ts(4), Lifecycle: &schema.Lifecycle{ExceptionID: "x_1", Expires: "2026-11-15"}},
		schema.Event{Type: "guard.tamper.detected", TS: ts(5), Tamper: &schema.Tamper{Findings: []schema.TamperFinding{
			{Client: "claude-code", Path: "~/.claude/settings.json", State: "modified"},
			{Client: "cursor", Path: "~/.cursor/hooks.json", State: "removed"},
		}}},
	)
	return out
}

func fortnightOptions() Options {
	return Options{
		Since: start(), Until: end(), Policy: "acme-baseline",
		Rules: []string{"default/local", "installs-ask", "no-destructive-outside-workspace", "no-outbound", "protect-secrets", "publish-default", "secrets-in-arguments"},
	}
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if flag.Lookup("update").Value.String() == "true" {
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	if diff := cmp.Diff(string(want), string(got)); diff != "" {
		t.Errorf("%s (-want +got):\n%s", name, diff)
	}
}

// TestReportFortnightGolden renders the synthetic 14-day log in each format (ux §2.8, guard-runtime §13.3).
func TestReportFortnightGolden(t *testing.T) {
	t.Parallel()
	r := Build(fortnight(), 0, fortnightOptions())
	for _, f := range []string{"table", "md", "json"} {
		got, err := r.Render(f)
		if err != nil {
			t.Fatalf("Render %s: %v", f, err)
		}
		golden(t, "fortnight."+f+".golden", got)
	}
	if _, err := r.Render("pdf"); err == nil {
		t.Error("Render pdf: no error, want an unknown-format error")
	}
}

// TestReportStructure checks the sections of the ux §2.8 sample in the table output.
func TestReportStructure(t *testing.T) {
	t.Parallel()
	got, err := Build(fortnight(), 0, fortnightOptions()).Render("table")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"Guard report · 2026-11-08 → 2026-11-22 · policy acme-baseline (observe) · 3 clients\n",
		"\nDecisions ", "\nPer day         median 4 would-ask · max 19 (2026-11-14)\n",
		"\nTop would-ask", "\nTop would-block", "\nNever fired     no-destructive-outside-workspace, secrets-in-arguments\n",
		"\nSuggestions\n", "\nReady to enforce? secruna guard validate && set mode: enforce\n",
	}
	last := -1
	for _, w := range want {
		i := strings.Index(string(got), w)
		if i < 0 || i < last {
			t.Errorf("section %q missing or out of order in:\n%s", w, got)
		}
		last = i
	}
}

// TestMedianAskPerDay compares the printed median with one computed here from asksPerDay (NFR-3.9).
func TestMedianAskPerDay(t *testing.T) {
	t.Parallel()
	sorted := slices.Clone(asksPerDay())
	slices.Sort(sorted)
	n := len(sorted)
	want := float64(sorted[(n-1)/2]+sorted[n/2]) / 2
	r := Build(fortnight(), 0, fortnightOptions())
	if r.MedianAsks != want {
		t.Errorf("MedianAsks = %v, want %v", r.MedianAsks, want)
	}
	if !bytes.Contains(must(r.Render("table")), fmt.Appendf(nil, "median %v would-ask", want)) {
		t.Error("the table does not print the median")
	}
	// An odd number of days, with a median that is not the mean: 1, 2, 9 asks.
	var odd []schema.Event
	for d, asks := range []int{9, 1, 2} {
		for i := range asks {
			odd = append(odd, decision(start().AddDate(0, 0, d).Add(time.Duration(i)*time.Minute), "codex", "ask", "r", "observe", false))
		}
	}
	if got := Build(odd, 0, Options{Since: start(), Until: end()}).MedianAsks; got != 2 {
		t.Errorf("odd MedianAsks = %v, want 2", got)
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

// repeat returns n copies of e, one minute apart from 09:00 of the first day.
func repeat(n int, e schema.Event) []schema.Event {
	out := make([]schema.Event, n)
	for i := range out {
		e.TS = start().Add(9*time.Hour + time.Duration(i)*time.Minute).Format("2006-01-02T15:04:05.000Z")
		out[i] = e
	}
	return out
}

// spread returns perDay copies of e on each of days days.
func spread(days, perDay int, e schema.Event) []schema.Event {
	var out []schema.Event
	for d := range days {
		for _, x := range repeat(perDay, e) {
			ts, _ := time.Parse("2006-01-02T15:04:05.000Z", x.TS)
			x.TS = ts.AddDate(0, 0, d).Format("2006-01-02T15:04:05.000Z")
			out = append(out, x)
		}
	}
	return out
}

// TestRecommendations checks that each rule of the §13.3 table fires exactly when its condition
// holds, on both sides of each threshold; the texts are in testdata/recommendations.golden.
func TestRecommendations(t *testing.T) {
	t.Parallel()
	obs := func(dec, rule, class string) schema.Event {
		return shell(decision(start(), "codex", dec, rule, "observe", false), class, "cat", "", "cat README.md")
	}
	enf := func(dec, rule, class string) schema.Event {
		return shell(decision(start(), "codex", dec, rule, "enforce", true), class, "cat", "", "cat README.md")
	}
	unlisted := func(server string) schema.Event {
		e := decision(start(), "codex", "ask", "mcp.unlisted", "enforce", true)
		e.DefaultUsed = "mcp.unlisted"
		return mcpCall(e, server, "query")
	}
	fourteen := Options{Since: start(), Until: end(), Rules: []string{"r", "quiet"}}
	short := Options{Since: start(), Until: start().AddDate(0, 0, 13), Rules: []string{"r", "quiet"}}
	failOpen := obs("auto", "r", "publish") // observe: only the fail-open keeps rule 6 silent
	failOpen.Resolution = "internal_error"
	cases := []struct {
		name   string
		events []schema.Event
		opts   Options
		unread int
		want   []int
	}{
		{"1 fires at 20 read/local asks", spread(5, 4, enf("ask", "r", "read")), short, 0, []int{1, 4}},
		{"1 silent at 19 asks", spread(5, 4, enf("ask", "r", "local"))[1:], short, 0, []int{4}},
		{"1 silent when one instance is not read or local", append(spread(5, 4, enf("ask", "r", "read"))[1:], enf("ask", "r", "publish")), short, 0, []int{4}},
		{"2 fires at 10 unlisted asks", spread(5, 2, unlisted("linear")), short, 0, []int{2}},
		{"2 silent at 9 unlisted asks", spread(5, 2, unlisted("linear"))[1:], short, 0, nil},
		{"3 fires for a rule silent for 14 days", repeat(1, enf("blocked", "r", "publish")), fourteen, 0, []int{3}},
		{"3 silent over 13 days", repeat(1, enf("blocked", "r", "publish")), short, 0, nil},
		{"3 not assessed without the policy's rules", repeat(1, enf("blocked", "r", "publish")), Options{Since: start(), Until: end()}, 0, nil},
		{"3 silent when the log starts after the period", spread(3, 1, enf("blocked", "r", "publish"))[2:], fourteen, 0, nil},
		{"4 fires with read/local decisions and none blocked", append(repeat(1, enf("auto", "r", "local")), enf("blocked", "r", "publish")), short, 0, []int{4}},
		{"4 silent with one blocked read", append(repeat(1, enf("auto", "r", "local")), enf("blocked", "r", "read")), short, 0, nil},
		{"4 silent with no read/local decision", repeat(1, enf("auto", "r", "publish")), short, 0, nil},
		{"5 fires at a median of 6", spread(3, 6, enf("ask", "r", "publish")), short, 0, []int{5}},
		{"5 silent at a median of 5", spread(3, 5, enf("ask", "r", "publish")), short, 0, nil},
		{"6 fires in observe without fail-open", repeat(1, obs("auto", "r", "publish")), short, 0, []int{6}},
		{"6 silent in enforce", repeat(1, enf("auto", "r", "publish")), short, 0, nil},
		{"6 silent with one fail-open", append(repeat(1, obs("auto", "r", "publish")), failOpen), short, 0, nil},
		{"6 silent with an unreadable line", repeat(1, obs("auto", "r", "publish")), short, 1, nil},
		{"6 silent with no decision", nil, short, 0, nil},
	}
	var all strings.Builder
	for _, c := range cases {
		r := Build(c.events, c.unread, c.opts)
		var got []int
		fmt.Fprintf(&all, "## %s\n", c.name)
		for _, rec := range r.Recommendations {
			got = append(got, rec.Rule)
			fmt.Fprintf(&all, "%d %s\n", rec.Rule, rec.Text)
		}
		if diff := cmp.Diff(c.want, got); diff != "" {
			t.Errorf("%s: rules (-want +got):\n%s", c.name, diff)
		}
	}
	golden(t, "recommendations.golden", []byte(all.String()))
}

// TestBuildFailsClosed: unreadable lines and an unparsable time are reported, never dropped silently.
func TestBuildFailsClosed(t *testing.T) {
	t.Parallel()
	bad := decision(start(), "codex", "auto", "r", "observe", false)
	bad.TS = "yesterday"
	r := Build([]schema.Event{bad}, 2, Options{Since: start(), Until: end()})
	if r.Unreadable != 3 || r.Total != 0 {
		t.Errorf("Unreadable, Total = %d, %d; want 3, 0", r.Unreadable, r.Total)
	}
	if !bytes.Contains(must(r.Render("table")), []byte("Unreadable      3 lines")) {
		t.Error("the table does not report the unreadable lines")
	}
}

// TestLoad reads the daily files that can hold a record of the period, decodes each line, leaves out
// the records after the period and counts the lines it cannot read. The log keeps a record with an
// earlier time in its newest file, so a file dated after the period can hold a record of it.
func TestLoad(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	dir := filepath.Join(home, "events")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	line := func(e schema.Event) string { return string(must(json.Marshal(e))) + "\n" }
	in := decision(start().Add(time.Hour), "codex", "ask", "r", "observe", false)
	files := map[string]string{
		"2026-11-07.jsonl": line(decision(start().Add(-time.Hour), "codex", "ask", "r", "observe", false)),
		"2026-11-08.jsonl": line(in) + "{not json\n" + `{"summary":"` + strings.Repeat("a", 20<<10) + `"}` + "\n" + `{"type":"guard.decision","ts":"yesterday"}` + "\n",
		"2026-11-23.jsonl": line(decision(end().Add(24*time.Hour), "codex", "ask", "after", "observe", false)) +
			line(decision(end().Add(-time.Second), "codex", "ask", "late", "observe", false)),
		"notes.txt": "ignored",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	events, unreadable, err := Load(t.Context(), home, start(), end())
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || unreadable != 3 || events[0].RuleID != "r" || events[1].RuleID != "late" {
		t.Errorf("Load = %d events, %d unreadable; want r and late, 3", len(events), unreadable)
	}
	if _, _, err := Load(t.Context(), filepath.Join(home, "absent"), start(), end()); err != nil {
		t.Errorf("Load of an absent log: %v, want no records and no error", err)
	}
}

// TestDisplay redacts a secret in the display form and replaces control characters (R7).
func TestDisplay(t *testing.T) {
	t.Parallel()
	token := "ghp_" + strings.Repeat("Ab3", 12)
	got := Display("curl -H 'Authorization: token " + token + "'\x1b[2J")
	if strings.Contains(got, token) || !strings.Contains(got, "[REDACTED:") || strings.ContainsRune(got, 0x1b) {
		t.Errorf("Display = %q", got)
	}
}

// FuzzBuild feeds arbitrary log bytes through ParseLines, Build and every format: no panic, and
// the JSON output stays valid.
func FuzzBuild(f *testing.F) {
	for _, e := range fortnight()[:40] {
		f.Add(append(must(json.Marshal(e)), '\n'))
	}
	f.Add([]byte("{not json\n{\"type\":\"guard.decision\",\"ts\":\"2026-11-09T00:00:00Z\",\"decision\":\"ask\",\"shell\":{\"program\":\"|\"}}\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		events, unreadable := ParseLines(b)
		r := Build(events, unreadable, fortnightOptions())
		for _, format := range []string{"table", "md", "json"} {
			out, err := r.Render(format)
			if err != nil || (format == "json" && !json.Valid(out)) {
				t.Fatalf("Render %s: %v", format, err)
			}
		}
	})
}

// TestTopGroupsByAction groups the top lists by normalised summary alone: one action decided by
// two rules is one group, labelled with its most frequent rule.
func TestTopGroupsByAction(t *testing.T) {
	t.Parallel()
	push := func(rule string) schema.Event {
		return shell(decision(start(), "codex", "ask", rule, "enforce", true), "read", "git", "push", "git push origin main")
	}
	events := append(spread(1, 12, push("a")), spread(1, 12, push("b"))...)
	events = append(events, push("b"))
	r := Build(events, 0, Options{Since: start(), Until: end()})
	if len(r.TopAsk) != 1 || r.TopAsk[0].Action != "git push <…>" || r.TopAsk[0].Rule != "b" || r.TopAsk[0].N != 25 {
		t.Errorf("TopAsk = %+v, want one group git push <…> by b, 25", r.TopAsk)
	}
	for _, rec := range r.Recommendations {
		if rec.Rule == ruleRoutineAsk {
			t.Errorf("rule 1 fired for a group that no one rule asked 20 times: %q", rec.Text)
		}
	}
}

// TestModeOfThePeriod: the heading and "Ready to enforce" read the mode of every decision of the
// period, not only the last one.
func TestModeOfThePeriod(t *testing.T) {
	t.Parallel()
	mixed := append(spread(3, 2, decision(start(), "codex", "auto", "r", "enforce", true)),
		decision(start().AddDate(0, 0, 5), "codex", "auto", "r", "observe", false))
	r := Build(mixed, 0, Options{Since: start(), Until: end()})
	if r.Mode != "mixed" {
		t.Errorf("Mode = %q, want mixed", r.Mode)
	}
	for _, rec := range r.Recommendations {
		if rec.Rule == ruleReady {
			t.Error("rule 6 fired on a period that was mostly enforced")
		}
	}
	observe := spread(3, 2, decision(start(), "codex", "auto", "r", "observe", false))
	if got := Build(observe, 0, Options{Since: start(), Until: end()}).Mode; got != "observe" {
		t.Errorf("observe-only Mode = %q", got)
	}
}

// TestExpiredExceptions counts the exceptions whose last day ends inside the period, including one
// added before it, and leaves out a removed one; an unparsable expires is unreadable.
func TestExpiredExceptions(t *testing.T) {
	t.Parallel()
	ts := func(d int) string {
		return start().AddDate(0, 0, d).Add(8 * time.Hour).Format("2006-01-02T15:04:05.000Z")
	}
	ex := func(typ string, d int, id, expires string) schema.Event {
		return schema.Event{Type: "guard.exception." + typ, TS: ts(d), Lifecycle: &schema.Lifecycle{ExceptionID: id, Expires: expires}}
	}
	events := []schema.Event{
		ex("added", -20, "x_before", "2026-11-09"), // added before the period, expires in it
		ex("added", -20, "x_old", "2026-11-01"),    // expired before the period
		ex("added", 2, "x_later", "2026-11-30"),    // expires after the period
		ex("added", 2, "x_removed", "2026-11-12"),  // removed before it expired
		ex("removed", 3, "x_removed", ""),
		ex("added", 2, "x_bad", "soon"),                                             // unparsable
		ex("added", 2, "x_last", "2026-11-21"),                                      // its last day is the last day of the period
		decision(start().AddDate(0, 0, -2), "codex", "auto", "r", "observe", false), // before the period
	}
	r := Build(events, 0, Options{Since: start(), Until: end()})
	if r.ExpiredExceptions != 2 || r.Unreadable != 1 || r.Total != 0 {
		t.Errorf("ExpiredExceptions, Unreadable, Total = %d, %d, %d; want 2, 1, 0", r.ExpiredExceptions, r.Unreadable, r.Total)
	}
}

// TestLoadTotalLimit refuses a log whose selected files together exceed the limit, and returns the
// position after the last complete line that it read, for --follow.
func TestLoadTotalLimit(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	dir := filepath.Join(home, "events")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	line := string(must(json.Marshal(decision(start().Add(time.Hour), "codex", "ask", "r", "observe", false)))) + "\n"
	for _, name := range []string{"2026-11-08.jsonl", "2026-11-09.jsonl"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(line+line+`{"partial`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := load(t.Context(), home, start(), end(), int64(3*len(line))); err == nil {
		t.Error("load over the total limit: no error")
	}
	got, err := load(t.Context(), home, start(), end(), int64(6*len(line)))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Events) != 4 || got.Unreadable != 2 || got.File != "2026-11-09.jsonl" || got.Offset != int64(2*len(line)) {
		t.Errorf("load = %d events, %d unreadable, %s at %d", len(got.Events), got.Unreadable, got.File, got.Offset)
	}
}

// TestDisplayFormatCharacters replaces bidirectional, zero-width and separator characters, which
// could make a logged command look different from what ran.
func TestDisplayFormatCharacters(t *testing.T) {
	t.Parallel()
	for _, r := range []rune{0x202a, 0x202e, 0x2066, 0x2069, 0x200b, 0x200d, 0xfeff, 0x2028, 0x2029} {
		if got := Display("rm " + string(r) + "x"); strings.ContainsRune(got, r) {
			t.Errorf("Display kept U+%04X: %q", r, got)
		}
	}
}

// TestWouldDecisions: a stricter decision that an observed rule would have made counts as a
// would-ask or would-block beside the decision itself, under the rule that would have made it; one
// that is not stricter than the decision (the record of an internal error) counts once.
func TestWouldDecisions(t *testing.T) {
	t.Parallel()
	with := func(e schema.Event, dec, rule string) schema.Event {
		e = shell(e, "local", "make", "deploy", "make deploy")
		e.Would = &schema.Would{Decision: dec, RuleID: rule, Reason: "Observed."}
		return e
	}
	at := start().Add(9 * time.Hour)
	events := []schema.Event{
		with(decision(at, "codex", "ask", "hard-ask", "enforce", true), "blocked", "observed-block"),
		with(decision(at, "codex", "auto", "default/local", "enforce", true), "ask", "observed-ask"),
		with(decision(at, "codex", "blocked", "builtin/internal-error", "observe", false), "blocked", "builtin/internal-error"),
		with(decision(at, "codex", "blocked", "hard-block", "enforce", true), "ask", "observed-ask"),
	}
	r := Build(events, 0, Options{Since: start(), Until: end(), Rules: []string{"observed-ask", "observed-block", "quiet"}})
	want := []Count{{"auto", 1}, {"ask", 1}, {"would ask", 1}, {"blocked", 1}, {"would block", 2}}
	if diff := cmp.Diff(want, r.Decisions); diff != "" {
		t.Errorf("Decisions (-want +got):\n%s", diff)
	}
	if r.Total != 4 || r.MaxAsks != 2 {
		t.Errorf("Total, MaxAsks = %d, %d; want 4, 2", r.Total, r.MaxAsks)
	}
	if len(r.TopAsk) != 1 || r.TopAsk[0].N != 2 || len(r.TopBlocked) != 1 || r.TopBlocked[0].N != 3 {
		t.Errorf("TopAsk, TopBlocked = %+v, %+v; want 2 asks and 3 blocks of one action", r.TopAsk, r.TopBlocked)
	}
	if diff := cmp.Diff([]string{"quiet"}, r.NeverFired); diff != "" {
		t.Errorf("NeverFired (-want +got):\n%s", diff)
	}
	for _, rec := range Build(events[:1], 0, Options{Since: start(), Until: end()}).Recommendations {
		if rec.Rule == ruleNoReadBlock {
			t.Error("rule 4 fired although a local command would have been blocked")
		}
	}
}

// TestMarkdownEscapes: text of the log or the policy cannot add markup to the Markdown report.
func TestMarkdownEscapes(t *testing.T) {
	t.Parallel()
	const markup = "[x](https://example.com)<img src=a>*b*_c_~d~`e`|f\\"
	const escaped = "\\[x\\](https://example.com)\\<img src=a\\>\\*b\\*\\_c\\_\\~d\\~\\`e\\`\\|f\\\\"
	action := decision(start(), "codex", "ask", markup, "observe", false)
	action.Summary = "a`b\\|c"
	r := Build([]schema.Event{action}, 0, Options{Since: start(), Until: end(), Policy: markup, Rules: []string{markup + "2"}})
	got := string(must(r.Render("md")))
	for _, w := range []string{
		"policy " + escaped + " (observe)", "- By rule: " + escaped + " 1\n", "- Never fired: " + escaped + "2\n",
		"| a\\`b\\\\\\|c | 1 | " + escaped + " |\n", "- Rule " + escaped + "2 never fired",
	} {
		if !strings.Contains(got, w) {
			t.Errorf("the report lacks %q", w)
		}
	}
	if strings.Contains(got, "[x](") || strings.Contains(got, "<img") && !strings.Contains(got, `\<img`) {
		t.Errorf("markup is not escaped:\n%s", got)
	}
}

// TestLoadFileLimit refuses a daily file over MaxFile instead of reporting a part of it.
func TestLoadFileLimit(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	path := filepath.Join(home, "events", "2026-11-08.jsonl")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	line := append(must(json.Marshal(decision(start().Add(time.Hour), "codex", "ask", "r", "observe", false))), '\n')
	if err := os.WriteFile(path, line, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, MaxFile+1); err != nil { // a sparse file
		t.Fatal(err)
	}
	if events, _, err := Load(t.Context(), home, start(), end()); err == nil || len(events) != 0 {
		t.Errorf("Load = %d events, %v; want an error and no events", len(events), err)
	}
}
