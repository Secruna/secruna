// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/guard/report"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/schema"
)

// logNow() is the injected clock of the guard log tests: noon UTC of the synthetic day.
func logNow() time.Time { return time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC) }

// logEntry is one decision of the synthetic day.
type logEntry struct {
	at                                    time.Time
	client, kind, decision, rule, summary string
	enforced                              bool
}

// synthDay() is a synthetic day of decisions (US-3.12), and one blocked decision of two days before.
func synthDay() []logEntry {
	return []logEntry{
		{logNow().Add(-50 * time.Hour), "codex", "shell", "blocked", "no-destructive", "rm -rf /tmp/old", true},
		{logNow().Add(-4 * time.Hour), "claude-code", "shell", "auto", "default/local", "pnpm test", true},
		{logNow().Add(-3 * time.Hour), "claude-code", "file_read", "blocked", "protect-secrets", "read ~/.aws/credentials", true},
		{logNow().Add(-2 * time.Hour), "codex", "shell", "ask", "publish-default", "git push origin main", true},
		{logNow().Add(-1 * time.Hour), "cursor", "shell", "blocked", "no-outbound", "curl -X POST https://hooks.example.com/x", false},
	}
}

// writeSynthLog appends entries to a chained log in a new home and returns the home.
func writeSynthLog(t *testing.T, entries []logEntry) string {
	t.Helper()
	home := t.TempDir()
	n := 0
	l, err := eventlog.Open(eventlog.Config{
		Home: home, ChainID: "0190f3a2-7b1c-7d4e-8f00-0123456789ab", OS: "linux", Version: "0.1.0-test",
		Now: logNow, NewID: func() string { n++; return fmt.Sprintf("evt_%026d", 1000+n) },
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, e := range entries {
		appendEntry(t.Context(), t, l, i, e)
	}
	return home
}

func appendEntry(ctx context.Context, t *testing.T, l *eventlog.Log, i int, e logEntry) {
	t.Helper()
	mode := "enforce"
	if !e.enforced {
		mode = "observe"
	}
	hash := "sha256:" + strings.Repeat("ab", 32)
	rec, err := event.NewDecision(
		event.Envelope{ID: fmt.Sprintf("evt_%026d", i+1), TS: e.at, Version: "0.1.0-test"},
		event.Call{Client: e.client, NativeEvent: "PreToolUse", Kind: e.kind, SessionModeSource: "default", Summary: e.summary},
		schema.Decision{
			Decision: e.decision, Enforced: e.enforced, Mode: mode, RuleID: e.rule, Reason: "Reason of " + e.rule + ".",
			PolicyHash: hash, SessionMode: "interactive", ActionFingerprint: hash,
		},
		event.Resolved{Resolution: "none"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Append(ctx, rec); err != nil {
		t.Fatal(err)
	}
}

// runGuardLog runs guard log with args on home and returns the exit code, standard output and standard error.
func runGuardLog(t *testing.T, home string, sleep func(context.Context, time.Duration) error, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := 0
	c := guardLogCommand(t.Context(), &stdout, &stderr, &code, func() (logDevice, error) {
		return logDevice{Home: home, Now: logNow, Sleep: sleep}, nil
	})
	c.SetArgs(args)
	c.SetOut(&stdout)
	c.SetErr(&stderr)
	if err := c.Execute(); err != nil {
		code = ExitUsage
	}
	return code, stdout.String(), stderr.String()
}

// TestGuardLogBlockedLastDay is US-3.12 row 1: --since 1d --decision blocked prints time, client,
// action summary, rule id and reason of each blocked decision of the day, and nothing else.
func TestGuardLogBlockedLastDay(t *testing.T) {
	t.Parallel()
	home := writeSynthLog(t, synthDay())
	code, out, errOut := runGuardLog(t, home, nil, "--since", "1d", "--decision", "blocked")
	if code != ExitOK || errOut != "" {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("got %d lines, want a header and 2 rows:\n%s", len(lines), out)
	}
	for _, w := range []string{"TIME", "CLIENT", "DECISION", "RULE", "ACTION", "REASON"} {
		if !strings.Contains(lines[0], w) {
			t.Errorf("header %q lacks %s", lines[0], w)
		}
	}
	rows := []string{
		"2026-11-22 09:00:00  claude-code  BLOCKED  protect-secrets  read ~/.aws/credentials  Reason of protect-secrets.",
		"2026-11-22 11:00:00  cursor       BLOCKED  no-outbound      curl -X POST https://hooks.example.com/x  Reason of no-outbound.",
	}
	for i, w := range rows {
		if got := strings.Join(strings.Fields(lines[i+1]), " "); got != strings.Join(strings.Fields(w), " ") {
			t.Errorf("row %d = %q, want %q", i+1, got, w)
		}
	}
}

// TestGuardLogFilters checks each filter on its own and the usage errors of bad values.
func TestGuardLogFilters(t *testing.T) {
	t.Parallel()
	home := writeSynthLog(t, synthDay())
	cases := []struct {
		args []string
		code int
		want []string // rule ids of the rows, in order
	}{
		{nil, ExitOK, []string{"no-destructive", "default/local", "protect-secrets", "publish-default", "no-outbound"}},
		{[]string{"--rule", "publish-default"}, ExitOK, []string{"publish-default"}},
		{[]string{"--client", "cursor"}, ExitOK, []string{"no-outbound"}},
		{[]string{"--enforced", "false"}, ExitOK, []string{"no-outbound"}},
		{[]string{"--decision", "ask,auto"}, ExitOK, []string{"default/local", "publish-default"}},
		{[]string{"--since", "2026-11-22", "--until", "2026-11-22T10:30:00Z"}, ExitOK, []string{"default/local", "protect-secrets", "publish-default"}},
		{[]string{"--since", "90m"}, ExitOK, []string{"no-outbound"}},
		{[]string{"--decision", "maybe"}, ExitUsage, nil},
		{[]string{"--enforced", "perhaps"}, ExitUsage, nil},
		{[]string{"--since", "soon"}, ExitUsage, nil},
		{[]string{"--since", "-3d"}, ExitUsage, nil},
	}
	for _, c := range cases {
		code, out, errOut := runGuardLog(t, home, nil, append([]string{"--json"}, c.args...)...)
		if code != c.code {
			t.Errorf("%v: exit %d, want %d (stderr %q)", c.args, code, c.code, errOut)
			continue
		}
		if strings.Contains(errOut, "soon") || strings.Contains(errOut, "maybe") || strings.Contains(errOut, "perhaps") {
			t.Errorf("%v: the error echoes the input: %q", c.args, errOut)
		}
		var got []string
		for line := range strings.Lines(out) {
			var e schema.Event
			if err := json.Unmarshal([]byte(line), &e); err != nil {
				t.Fatalf("%v: line is not JSON: %v", c.args, err)
			}
			if e.Local != nil {
				t.Errorf("%v: --json prints the local members", c.args)
			}
			got = append(got, e.RuleID)
		}
		if diff := cmp.Diff(c.want, got); diff != "" {
			t.Errorf("%v (-want +got):\n%s", c.args, diff)
		}
	}
}

// TestGuardLogVerify is US-3.12 row 2: an intact log prints chain intact, the count and the head
// hash and exits 0; after one line is deleted it prints the break position and exits 1.
func TestGuardLogVerify(t *testing.T) {
	t.Parallel()
	home := writeSynthLog(t, synthDay())
	code, out, _ := runGuardLog(t, home, nil, "--verify")
	files, _ := filepath.Glob(filepath.Join(home, "events", "*.jsonl"))
	if len(files) != 2 {
		t.Fatalf("want two daily files, got %v", files)
	}
	b, err := os.ReadFile(files[1])
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(strings.TrimSuffix(string(b), "\n"), "\n")
	var last schema.Event
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &last); err != nil {
		t.Fatal(err)
	}
	if want := "chain intact · 5 records · head " + strings.TrimPrefix(last.Hash, "sha256:")[:12] + "\n"; code != ExitOK || out != want {
		t.Errorf("intact: exit %d, out %q; want 0, %q", code, out, want)
	}
	// Delete the second line of the newest file (seq 3).
	cut := strings.Join(append([]string{lines[0]}, lines[2:]...), "") + "\n"
	if err := os.WriteFile(files[1], []byte(cut), 0o600); err != nil { //nolint:gosec // G703: a daily file of the test's own temporary log.
		t.Fatal(err)
	}
	code, out, _ = runGuardLog(t, home, nil, "--verify")
	if code != ExitFindings || !strings.HasPrefix(out, "chain broken at seq 3: ") || !strings.Contains(out, "2026-11-22.jsonl line 2") {
		t.Errorf("one line deleted: exit %d, out %q; want 1 and the break at seq 3", code, out)
	}
	// An empty home fails closed: no records is not intact.
	if code, _, _ := runGuardLog(t, t.TempDir(), nil, "--verify"); code != ExitFindings {
		t.Errorf("empty log: exit %d, want 1", code)
	}
}

// TestGuardLogDisplayRedaction is redaction point R7: a secret that reached the log (the pattern
// set grew after it was written) is printed in the display form, in the table and in --json, and
// control characters are not passed to the terminal.
func TestGuardLogDisplayRedaction(t *testing.T) {
	t.Parallel()
	raw, values, err := ruletest.Expand([]byte("{{secret:github_token:1}}"), "guard-log")
	if err != nil || len(values) != 1 {
		t.Fatal(err)
	}
	token := string(raw)
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "events"), 0o700); err != nil {
		t.Fatal(err)
	}
	rec := schema.Event{
		Schema: "secruna.event/v1", Type: "guard.decision", TS: "2026-11-22T11:30:00.000Z", Client: "codex", Kind: "shell",
		Decision: "blocked", RuleID: "no-outbound", Reason: "Outbound \x1b[31m" + token, Summary: "curl -H 'token " + token + "' https://api.example.com",
		Enforced: new(bool), Local: &schema.EventLocal{ArgsRedacted: token},
	}
	line, _ := json.Marshal(rec)
	if err := os.WriteFile(filepath.Join(home, "events", "2026-11-22.jsonl"), append(line, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{nil, {"--json"}} {
		code, out, _ := runGuardLog(t, home, nil, args...)
		if code != ExitOK || strings.Contains(out, token) || !strings.Contains(out, "[REDACTED:github_token") || strings.ContainsRune(out, 0x1b) {
			t.Errorf("%v: exit %d, out %q", args, code, out)
		}
	}
}

// TestGuardLogFollow prints a record appended after the start, polling without the lock.
func TestGuardLogFollow(t *testing.T) {
	t.Parallel()
	home := writeSynthLog(t, synthDay()[:2])
	l, err := eventlog.Open(eventlog.Config{
		Home: home, ChainID: "0190f3a2-7b1c-7d4e-8f00-0123456789ab", Version: "0.1.0-test",
		Now: logNow, NewID: func() string { return fmt.Sprintf("evt_%026d", 9) },
	})
	if err != nil {
		t.Fatal(err)
	}
	polls := 0
	sleep := func(ctx context.Context, d time.Duration) error {
		polls++
		if d != 250*time.Millisecond {
			t.Errorf("poll interval %v, want 250ms", d)
		}
		switch polls {
		case 1:
			appendEntry(ctx, t, l, 50, logEntry{logNow().Add(time.Minute), "cursor", "shell", "ask", "late-rule", "make deploy", true})
		case 3:
			return context.Canceled
		}
		return nil
	}
	code, out, _ := runGuardLog(t, home, sleep, "--follow", "--decision", "ask")
	if code != ExitOK || !strings.Contains(out, "late-rule") || strings.Count(out, "make deploy") != 1 || strings.Contains(out, "default/local") {
		t.Errorf("follow: exit %d, out %q", code, out)
	}
}

// TestGuardLogFollowRollover: --follow prints the rest of a daily file and moves on to the file of
// the next day, each record once.
func TestGuardLogFollowRollover(t *testing.T) {
	t.Parallel()
	home := writeSynthLog(t, synthDay()[:2])
	n := 0
	now := logNow()
	l, err := eventlog.Open(eventlog.Config{
		Home: home, ChainID: "0190f3a2-7b1c-7d4e-8f00-0123456789ab", OS: "linux", Version: "0.1.0-test",
		Now: func() time.Time { return now }, NewID: func() string { n++; return fmt.Sprintf("evt_%026d", 2000+n) },
	})
	if err != nil {
		t.Fatal(err)
	}
	polls := 0
	sleep := func(ctx context.Context, _ time.Duration) error {
		polls++
		switch polls {
		case 1: // both between two polls: the last record of the day and the first of the next
			appendEntry(ctx, t, l, 50, logEntry{now, "cursor", "shell", "ask", "late-rule", "make evening", true})
			now = now.AddDate(0, 0, 1)
			appendEntry(ctx, t, l, 51, logEntry{now, "cursor", "shell", "ask", "late-rule", "make morning", true})
		case 2:
			appendEntry(ctx, t, l, 52, logEntry{now, "cursor", "shell", "ask", "late-rule", "make noon", true})
		case 4:
			return context.Canceled
		}
		return nil
	}
	code, out, errOut := runGuardLog(t, home, sleep, "--follow")
	if filepath.Base(newestDayFile(t, home)) != "2026-11-23.jsonl" {
		t.Fatal("the log did not roll over to the next day")
	}
	evening, morning, noon := strings.Index(out, "make evening"), strings.Index(out, "make morning"), strings.Index(out, "make noon")
	if code != ExitOK || errOut != "" || evening < 0 || morning < evening || noon < morning || strings.Count(out, "make ") != 3 {
		t.Errorf("follow: exit %d, stderr %q, out:\n%s", code, errOut, out)
	}
}

// newestDayFile returns the path of the newest daily file of home.
func newestDayFile(t *testing.T, home string) string {
	t.Helper()
	files, err := report.DayFiles(home)
	if err != nil || len(files) == 0 {
		t.Fatalf("no daily file: %v", err)
	}
	return filepath.Join(home, "events", files[len(files)-1])
}

func appendRaw(t *testing.T, path, text string) {
	t.Helper()
	fh, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fh.Close() }()
	if _, err := fh.WriteString(text); err != nil {
		t.Fatal(err)
	}
}

// TestGuardLogFollowCursor: --follow continues from the position the first read ended at, so a
// line that was still being written then is printed once it is complete.
func TestGuardLogFollowCursor(t *testing.T) {
	t.Parallel()
	home := writeSynthLog(t, synthDay()[:2])
	path := newestDayFile(t, home)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(b, []byte("\n"))
	last := lines[len(lines)-2]
	if err := os.WriteFile(path, bytes.Join(lines[:len(lines)-2], nil), 0o600); err != nil { //nolint:gosec // G703: a daily file of the test's own temporary log.
		t.Fatal(err)
	}
	appendRaw(t, path, string(last[:10])) // half a line: the writer has not finished it
	polls := 0
	sleep := func(context.Context, time.Duration) error {
		polls++
		switch polls {
		case 1:
			appendRaw(t, path, string(last[10:]))
		case 3:
			return context.Canceled
		}
		return nil
	}
	_, out, _ := runGuardLog(t, home, sleep, "--follow")
	if !strings.Contains(out, "pnpm test") {
		t.Errorf("follow lost the line completed after the first read: %q", out)
	}
}

// TestGuardLogFollowUnreadable: an unreadable line appended while following is reported on
// standard error and gives exit 1, as without --follow.
func TestGuardLogFollowUnreadable(t *testing.T) {
	t.Parallel()
	home := writeSynthLog(t, synthDay()[:2])
	path := newestDayFile(t, home)
	polls := 0
	sleep := func(context.Context, time.Duration) error {
		polls++
		switch polls {
		case 1:
			appendRaw(t, path, "{not a record\n")
		case 3:
			return context.Canceled
		}
		return nil
	}
	code, _, stderr := runGuardLog(t, home, sleep, "--follow")
	if code != ExitFindings || !strings.Contains(stderr, "1 lines of the event log could not be read") {
		t.Errorf("follow: exit %d, stderr %q; want 1 and the count", code, stderr)
	}
}

// TestGuardReportExceptionBeforePeriod: guard report reads back far enough to see an exception
// added before the period that expires in it.
func TestGuardReportExceptionBeforePeriod(t *testing.T) {
	t.Parallel()
	home := writeSynthLog(t, synthDay())
	line := `{"type":"guard.exception.added","ts":"2026-10-30T08:00:00.000Z","lifecycle":{"exception_id":"x_1","expires":"2026-11-10"}}` + "\n"
	if err := os.WriteFile(filepath.Join(home, "events", "2026-10-30.jsonl"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := 0
	c := guardReportCommand(t.Context(), &stdout, &stderr, &code, func() (reportDevice, error) {
		return reportDevice{Home: home, Now: logNow, Rules: func(context.Context) []string { return nil }}, nil
	})
	c.SetArgs([]string{"--since", "14d"})
	if err := c.Execute(); err != nil || code != ExitOK || !strings.Contains(stdout.String(), "Exceptions      1 expired") {
		t.Errorf("exit %d, out:\n%s", code, stdout.String())
	}
}

// TestPolicyRuleIDsMatchDecisions: the rule ids that guard report compares with the log are in the
// qualified form that a decision of the same policy names, so a rule that fired is not "never fired".
func TestPolicyRuleIDsMatchDecisions(t *testing.T) {
	t.Parallel()
	f := newExplainFixture(t, readTestdata(t, "a55-user.yaml"))
	ids := policyRuleIDs(t.Context(), f.dev)
	code, stdout, stderr := explain(t, f, "--shell", "git push origin main", "--format", "json")
	var doc struct{ Decision schema.Decision }
	if code != ExitOK || json.Unmarshal([]byte(stdout), &doc) != nil {
		t.Fatalf("explain: exit %d, stderr %q", code, stderr)
	}
	if doc.Decision.RuleID != "user/my-pushes-are-fine" || !slices.Contains(ids, doc.Decision.RuleID) {
		t.Errorf("decision rule %q, policy rule ids %q", doc.Decision.RuleID, ids)
	}
	r := report.Build([]schema.Event{{Type: "guard.decision", TS: "2026-11-22T09:00:00.000Z", Decision: "auto", RuleID: doc.Decision.RuleID}}, 0,
		report.Options{Since: logNow().AddDate(0, 0, -1), Until: logNow(), Rules: ids})
	if slices.Contains(r.NeverFired, doc.Decision.RuleID) {
		t.Errorf("the rule that decided is listed as never fired: %q", r.NeverFired)
	}
}

// TestGuardReportCommand runs guard report on the synthetic day in each format and refuses an unknown one.
func TestGuardReportCommand(t *testing.T) {
	t.Parallel()
	home := writeSynthLog(t, synthDay())
	run := func(args ...string) (int, string) {
		var stdout, stderr bytes.Buffer
		code := 0
		c := guardReportCommand(t.Context(), &stdout, &stderr, &code, func() (reportDevice, error) {
			return reportDevice{Home: home, Now: logNow, Rules: func(context.Context) []string { return []string{"publish-default", "silent-rule"} }}, nil
		})
		c.SetArgs(args)
		if err := c.Execute(); err != nil {
			code = ExitUsage
		}
		return code, stdout.String()
	}
	if code, out := run("--since", "14d"); code != ExitOK || !strings.Contains(out, "Guard report · 2026-11-08 → 2026-11-22") || !strings.Contains(out, "silent-rule") {
		t.Errorf("table: exit %d, out:\n%s", code, out)
	}
	if code, out := run("--format", "json"); code != ExitOK || !json.Valid([]byte(out)) {
		t.Errorf("json: exit %d, out:\n%s", code, out)
	}
	if code, out := run("--format", "md"); code != ExitOK || !strings.HasPrefix(out, "# Guard report") {
		t.Errorf("md: exit %d, out:\n%s", code, out)
	}
	if code, _ := run("--format", "pdf"); code != ExitUsage {
		t.Errorf("pdf: exit %d, want 2", code)
	}
}

// TestGuardLogReportCommandNames builds the commands of the device as cmd/secruna will register them.
func TestGuardLogReportCommandNames(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	code := 0
	if n := newGuardLog(t.Context(), &out, &out, &code).Name(); n != "log" {
		t.Errorf("log command name %q", n)
	}
	if n := newGuardReport(t.Context(), &out, &out, Build{}, &code).Name(); n != "report" {
		t.Errorf("report command name %q", n)
	}
}

// TestGuardLogJSONRedactsEveryMember: --json passes every string member through the display form,
// and leaves a record without a secret as it is in the log, except for the local members.
func TestGuardLogJSONRedactsEveryMember(t *testing.T) {
	t.Parallel()
	raw, _, err := ruletest.Expand([]byte("{{secret:github_token:1}}"), "guard-log")
	if err != nil {
		t.Fatal(err)
	}
	token := string(raw)
	rec := schema.Event{
		Type: "guard.decision", TS: "2026-11-22T11:30:00.000Z", Client: token, NativeTool: token, Decision: "ask", RuleID: token,
		Repo: &schema.Repo{Remote: token, Branch: token}, Shell: &schema.EventShell{Program: token, Programs: []string{"env", token}},
		MCP: &schema.EventMCP{Server: token, Tool: token + "\x1b[2J", ArgKeys: []string{token}}, Paths: []string{token},
		MatchedRules: []schema.MatchedRule{{RuleID: token}}, Would: &schema.Would{Decision: "blocked", Reason: token},
	}
	line, _ := json.Marshal(rec)
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "events"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "events", "2026-11-22.jsonl"), append(line, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := runGuardLog(t, home, nil, "--json")
	if code != ExitOK || strings.Contains(out, token) || strings.Contains(out, "u001b") || strings.Count(out, "[REDACTED:github_token") != 13 {
		t.Errorf("exit %d, out %q", code, out)
	}

	home = writeSynthLog(t, synthDay())
	b, err := os.ReadFile(newestDayFile(t, home))
	if err != nil {
		t.Fatal(err)
	}
	stored, _ := report.ParseLines(b)
	_, out, _ = runGuardLog(t, home, nil, "--json", "--since", "1d")
	printed, _ := report.ParseLines([]byte(out))
	for i := range stored {
		stored[i].Local = nil
	}
	if diff := cmp.Diff(stored, printed); diff != "" {
		t.Errorf("a record without a secret changed (-stored +printed):\n%s", diff)
	}
}

// TestParseWhenDays: a day of --since is 24 hours whatever the time zone of the device, also over
// a change to or from daylight saving time, as the log and the report count UTC days.
func TestParseWhenDays(t *testing.T) {
	t.Parallel()
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	for _, now := range []time.Time{
		time.Date(2026, 10, 26, 12, 0, 0, 0, berlin), // summer time ended on 25 October
		time.Date(2026, 3, 30, 12, 0, 0, 0, berlin),  // summer time began on 29 March
	} {
		got, err := parseWhen("2d", now)
		if err != nil || now.Sub(got) != 48*time.Hour {
			t.Errorf("parseWhen(2d) at %v is %v back (%v), want 48h", now, now.Sub(got), err)
		}
	}
}

// TestGuardReportPolicyUnreadable: without a valid policy the rule ids are unknown, and the report
// says that never-fired rules are not assessed instead of listing none.
func TestGuardReportPolicyUnreadable(t *testing.T) {
	t.Parallel()
	for name, text := range map[string]string{"absent": "", "invalid": "version: [\n"} {
		f := newExplainFixture(t, []byte(text))
		if ids := policyRuleIDs(t.Context(), f.dev); ids != nil {
			t.Errorf("%s policy: rule ids %q, want nil", name, ids)
		}
		home := writeSynthLog(t, synthDay())
		var stdout, stderr bytes.Buffer
		code := 0
		c := guardReportCommand(t.Context(), &stdout, &stderr, &code, func() (reportDevice, error) {
			return reportDevice{Home: home, Now: logNow, Rules: func(ctx context.Context) []string { return policyRuleIDs(ctx, f.dev) }}, nil
		})
		c.SetArgs([]string{"--since", "14d"})
		if err := c.Execute(); err != nil || code != ExitOK || !strings.Contains(stdout.String(), "Never fired     not assessed (the current policy could not be read)") {
			t.Errorf("%s policy: exit %d, out:\n%s", name, code, stdout.String())
		}
	}
}
