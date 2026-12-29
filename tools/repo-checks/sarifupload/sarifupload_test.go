// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sarifupload

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// corpusExpected is the expected.json of the incident fixture the nightly
// workflow scans and uploads.
const corpusExpected = "../../../testdata/fixtures/corpus/ms-actions-writeup/expected.json"

const movedPath = ".github/workflows/agent-review.yml"

func runMain(t *testing.T, args ...string) (int, string, string) {
	t.Helper()

	var stdout, stderr bytes.Buffer

	code := Main(t.Context(), args, &stdout, &stderr)

	return code, stdout.String(), stderr.String()
}

func replayArgs(session string) []string {
	return []string{"-expected", corpusExpected, "-session", session, "-move-path", movedPath, "-move-lines", "2"}
}

// The checker in replay mode: the matching session passes; the negative
// controls (an alert on the wrong line, duplicates after a re-upload, a new
// alert number after a moved line) fail with exit 1 and name the problem.
func TestReplay(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		session  string
		wantCode int
		wantOut  []string
		notOut   []string
	}{
		{
			name:     "matching alerts",
			session:  "testdata/session-match.json",
			wantCode: kit.ExitClean,
			wantOut: []string{
				"sarifupload: first upload: 5 findings, 5 open alerts of Secruna Scan",
				"sarifupload: RESULT started-without-alerts=not-assessed",
				"sarifupload: RESULT reupload-duplicates=no",
				"sarifupload: RESULT moved-line-kept-identity=yes",
				"sarifupload: 0 problems",
			},
			notOut: []string{"alert 90", "alert 91"},
		},
		{
			name:     "alert on the wrong line (negative control)",
			session:  "testdata/session-wrong-line.json",
			wantCode: kit.ExitViolation,
			wantOut: []string{
				"sarifupload: first upload: alert 3 SCN-604 at .github/workflows/agent-review.yml:22 matches no expected finding",
				"sarifupload: first upload: finding SCN-604 at .github/workflows/agent-review.yml:21 has no open alert",
				"sarifupload: 2 problems",
			},
		},
		{
			name:     "re-upload creates duplicates (negative control)",
			session:  "testdata/session-duplicate.json",
			wantCode: kit.ExitViolation,
			wantOut: []string{
				"sarifupload: re-upload: alert 6 SCN-601 at .github/workflows/agent-review.yml:17 matches no expected finding",
				"sarifupload: re-upload: alert 10 SCN-608 at .github/workflows/agent-review.yml:20 matches no expected finding",
				"sarifupload: RESULT reupload-duplicates=yes",
				"sarifupload: 5 problems",
			},
		},
		{
			name:     "moved line gets a new alert (negative control)",
			session:  "testdata/session-moved-new-number.json",
			wantCode: kit.ExitViolation,
			wantOut: []string{
				"sarifupload: moved line: finding SCN-601 at .github/workflows/agent-review.yml:19 is alert 6, was alert 1",
				"sarifupload: moved line: finding SCN-608 at .github/workflows/agent-review.yml:22 is alert 10, was alert 5",
				"sarifupload: RESULT reupload-duplicates=no",
				"sarifupload: RESULT moved-line-kept-identity=no",
				"sarifupload: 5 problems",
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			code, stdout, stderr := runMain(t, replayArgs(test.session)...)
			if code != test.wantCode {
				t.Errorf("exit code = %d, want %d\nstdout:\n%s\nstderr:\n%s", code, test.wantCode, stdout, stderr)
			}

			for _, want := range test.wantOut {
				if !strings.Contains(stdout, want+"\n") {
					t.Errorf("stdout lacks %q\nstdout:\n%s", want, stdout)
				}
			}

			for _, unwanted := range test.notOut {
				if strings.Contains(stdout, unwanted) {
					t.Errorf("stdout holds %q\nstdout:\n%s", unwanted, stdout)
				}
			}
		})
	}
}

func alert(number int, state, rule, path string, line int) Alert {
	var a Alert

	a.Number, a.State, a.Rule.ID, a.Tool.Name = number, state, rule, ToolName
	a.MostRecentInstance.Location.Path, a.MostRecentInstance.Location.StartLine = path, line

	return a
}

// Check compares each step on its own; the order of the alerts in a response
// does not change the result.
func TestCheck(t *testing.T) {
	t.Parallel()

	expected := []Finding{
		{RuleID: "SCN-608", Path: "a.yml", StartLine: 12},
		{RuleID: "SCN-601", Path: "a.yml", StartLine: 17},
		{RuleID: "SCN-601", Path: "b.yml", StartLine: 3},
	}
	first := []Alert{alert(2, "open", "SCN-601", "a.yml", 17), alert(1, "open", "SCN-608", "a.yml", 12), alert(3, "open", "SCN-601", "b.yml", 3)}
	moved := []Alert{alert(3, "open", "SCN-601", "b.yml", 3), alert(1, "open", "SCN-608", "a.yml", 13), alert(2, "open", "SCN-601", "a.yml", 18)}

	tests := []struct {
		name    string
		session Session
		want    []string
	}{
		{
			name:    "every step matches",
			session: Session{First: first, Second: first, Moved: moved},
		},
		{
			name:    "no alert at all",
			session: Session{First: []Alert{}, Second: first, Moved: moved},
			want: []string{
				"first upload: finding SCN-601 at a.yml:17 has no open alert",
				"first upload: finding SCN-601 at b.yml:3 has no open alert",
				"first upload: finding SCN-608 at a.yml:12 has no open alert",
			},
		},
		{
			name:    "alert of another rule at the finding's line",
			session: Session{First: []Alert{alert(1, "open", "SCN-608", "a.yml", 12), alert(2, "open", "SCN-602", "a.yml", 17), alert(3, "open", "SCN-601", "b.yml", 3)}, Second: first, Moved: moved},
			want: []string{
				"first upload: alert 2 SCN-602 at a.yml:17 matches no expected finding",
				"first upload: finding SCN-601 at a.yml:17 has no open alert",
			},
		},
		{
			name:    "alert in another file",
			session: Session{First: []Alert{alert(1, "open", "SCN-608", "a.yml", 12), alert(2, "open", "SCN-601", "a.yml", 17), alert(3, "open", "SCN-601", "c.yml", 3)}, Second: first, Moved: moved},
			want: []string{
				"first upload: alert 3 SCN-601 at c.yml:3 matches no expected finding",
				"first upload: finding SCN-601 at b.yml:3 has no open alert",
			},
		},
		{
			name:    "a dismissed alert does not count as the finding's alert",
			session: Session{First: []Alert{alert(1, "dismissed", "SCN-608", "a.yml", 12), alert(2, "open", "SCN-601", "a.yml", 17), alert(3, "open", "SCN-601", "b.yml", 3)}, Second: first, Moved: moved},
			want:    []string{"first upload: finding SCN-608 at a.yml:12 has no open alert"},
		},
		{
			name:    "moved file not shifted",
			session: Session{First: first, Second: first, Moved: first},
			want: []string{
				"moved line: alert 1 SCN-608 at a.yml:12 matches no expected finding",
				"moved line: alert 2 SCN-601 at a.yml:17 matches no expected finding",
				"moved line: finding SCN-601 at a.yml:18 has no open alert",
				"moved line: finding SCN-608 at a.yml:13 has no open alert",
			},
		},
		{
			name:    "a path from the API cannot start a new log line",
			session: Session{First: append([]Alert{alert(9, "open", "SCN-601", "x.yml\n::error::injected", 1)}, first...), Second: first, Moved: moved},
			want:    []string{"first upload: alert 9 SCN-601 at x.yml::error::injected:1 matches no expected finding"},
		},
		{
			name:    "the re-upload renumbers one alert",
			session: Session{First: first, Second: []Alert{alert(1, "open", "SCN-608", "a.yml", 12), alert(7, "open", "SCN-601", "a.yml", 17), alert(3, "open", "SCN-601", "b.yml", 3)}, Moved: moved},
			want:    []string{"re-upload: finding SCN-601 at a.yml:17 is alert 7, was alert 2"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got := Check(expected, test.session, Move{Path: "a.yml", Lines: 1})
			if diff := cmp.Diff(test.want, got.Problems); diff != "" {
				t.Errorf("Check() problems (-want +got):\n%s", diff)
			}
		})
	}
}

// The re-upload verdict says "yes" only when the re-upload added an alert or
// renumbered one. An alert that disappeared without a new one is no evidence of
// duplicates either way: "not-assessed", never "no".
func TestReuploadVerdict(t *testing.T) {
	t.Parallel()

	expected := []Finding{
		{RuleID: "SCN-608", Path: "a.yml", StartLine: 12},
		{RuleID: "SCN-601", Path: "a.yml", StartLine: 17},
	}
	first := []Alert{alert(1, "open", "SCN-608", "a.yml", 12), alert(2, "open", "SCN-601", "a.yml", 17)}

	tests := []struct {
		name   string
		first  []Alert
		second []Alert
		want   string
	}{
		{name: "same alerts", first: first, second: first, want: "no"},
		{name: "an alert disappeared", first: first, second: first[:1], want: "not-assessed"},
		{name: "every alert disappeared", first: first, second: []Alert{}, want: "not-assessed"},
		{name: "a duplicate alert", first: first, second: append([]Alert{alert(3, "open", "SCN-601", "a.yml", 17)}, first...), want: "yes"},
		{name: "a renumbered alert", first: first, second: []Alert{alert(1, "open", "SCN-608", "a.yml", 12), alert(3, "open", "SCN-601", "a.yml", 17)}, want: "yes"},
		{name: "one disappeared, one renumbered", first: first, second: []Alert{alert(3, "open", "SCN-601", "a.yml", 17)}, want: "yes"},
		{name: "the first upload failed", first: first[:1], second: first, want: "not-assessed"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			session := Session{First: test.first, Second: test.second, Moved: first}
			if got := Check(expected, session, Move{Path: "b.yml", Lines: 1}).ReuploadDuplicate; got != test.want {
				t.Errorf("ReuploadDuplicate = %q, want %q", got, test.want)
			}
		})
	}
}

// Whether the test repository held an alert of the tool before the first
// upload, in any state. A session without that list says so; it is not "yes".
func TestStartedWithoutAlerts(t *testing.T) {
	t.Parallel()

	other := alert(1, "open", "other-rule", "a.yml", 1)
	other.Tool.Name = "another tool"

	tests := []struct {
		name   string
		before []Alert
		want   string
	}{
		{name: "not read", want: "not-assessed"},
		{name: "no alert", before: []Alert{}, want: "yes"},
		{name: "an alert of another tool", before: []Alert{other}, want: "yes"},
		{name: "an open alert", before: []Alert{other, alert(2, "open", "SCN-608", "a.yml", 12)}, want: "no"},
		{name: "a fixed alert", before: []Alert{alert(2, "fixed", "SCN-608", "a.yml", 12)}, want: "no"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := Check(nil, Session{Before: test.before}, Move{}).StartedWithoutAlerts; got != test.want {
				t.Errorf("StartedWithoutAlerts = %q, want %q", got, test.want)
			}
		})
	}
}

// Absent, empty or unparsable input never passes: exit 2.
func TestFailsClosed(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}

		return path
	}

	match := "testdata/session-match.json"
	noMoved := write("no-moved.json", `{"first": [], "second": []}`)
	notJSON := write("not-json.json", `{"first": [`)
	noNumber := write("no-number.json", `{"first": [{"state": "open"}], "second": [], "moved": []}`)
	noNumberBefore := write("no-number-before.json", `{"before": [{"state": "open"}], "first": [], "second": [], "moved": []}`)
	noFindings := write("no-findings.json", `{"findings": []}`)
	badFinding := write("bad-finding.json", `{"findings": [{"rule_id": "SCN-601", "path": "", "start_line": 0}]}`)
	big := write("big.json", `{"first": [`+strings.Repeat(" ", maxFileBytes)+`]}`)

	tests := []struct {
		name string
		args []string
	}{
		{name: "no arguments", args: nil},
		{name: "no session", args: []string{"-expected", corpusExpected, "-move-path", movedPath, "-move-lines", "2"}},
		{name: "missing session file", args: replayArgs(filepath.Join(dir, "absent.json"))},
		{name: "session without the moved step", args: replayArgs(noMoved)},
		{name: "session is not JSON", args: replayArgs(notJSON)},
		{name: "alert without a number", args: replayArgs(noNumber)},
		{name: "alert before the first upload without a number", args: replayArgs(noNumberBefore)},
		{name: "session over the size limit", args: replayArgs(big)},
		{name: "no expected finding", args: []string{"-expected", noFindings, "-session", match, "-move-path", movedPath, "-move-lines", "2"}},
		{name: "finding without path or line", args: []string{"-expected", badFinding, "-session", match, "-move-path", movedPath, "-move-lines", "2"}},
		{name: "no line moved", args: []string{"-expected", corpusExpected, "-session", match, "-move-path", movedPath, "-move-lines", "0"}},
		{name: "no moved path", args: []string{"-expected", corpusExpected, "-session", match, "-move-lines", "2"}},
		{name: "moved path holds no finding", args: []string{"-expected", corpusExpected, "-session", match, "-move-path", "other.yml", "-move-lines", "2"}},
		{name: "extra argument", args: append(replayArgs(match), "extra")},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			code, stdout, stderr := runMain(t, test.args...)
			if code != kit.ExitCannotRun {
				t.Errorf("exit code = %d, want %d\nstdout:\n%s\nstderr:\n%s", code, kit.ExitCannotRun, stdout, stderr)
			}

			if strings.Contains(stdout, "0 problems") {
				t.Errorf("stdout reports a pass:\n%s", stdout)
			}
		})
	}
}

// ParseSession never panics, and what it accepts has every step and only
// numbered alerts.
func FuzzParseSession(f *testing.F) {
	for _, name := range []string{"session-match.json", "session-wrong-line.json"} {
		content, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}

		f.Add(content)
	}

	f.Add([]byte(`{"first": null, "second": [], "moved": []}`))

	f.Fuzz(func(t *testing.T, content []byte) {
		session, err := ParseSession(content)
		if err != nil {
			return
		}

		if session.First == nil || session.Second == nil || session.Moved == nil {
			t.Fatalf("accepted a session without a step: %+v", session)
		}

		for _, step := range [][]Alert{session.Before, session.First, session.Second, session.Moved} {
			for _, a := range step {
				if a.Number <= 0 {
					t.Fatalf("accepted an alert without a number: %+v", a)
				}
			}
		}
	})
}
