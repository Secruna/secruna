// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"go.yaml.in/yaml/v3"
)

// ev is one line of `go test -json` output.
func ev(action, test string) string {
	if test == "" {
		return `{"Action":"` + action + `","Package":"example.test/suite"}` + "\n"
	}
	return `{"Action":"` + action + `","Package":"example.test/suite","Test":"` + test + `"}` + "\n"
}

func passing(tests ...string) []byte {
	var b strings.Builder
	b.WriteString("not json: build line\n")
	for _, t := range tests {
		b.WriteString(ev("run", t) + ev("pass", t))
	}
	b.WriteString(ev("pass", ""))
	return []byte(b.String())
}

func versionsOut() map[string][]byte {
	return map[string][]byte{
		"claude-code": []byte("2.1.330 (Claude Code)\n"),
		"cursor-cli":  []byte("2026.11.20-abc123\n"),
		"codex":       []byte("codex-cli 0.172.0\n"),
	}
}

func allPassing() map[string][]byte {
	return map[string][]byte{
		"clients":     passing("TestClientScenarios", "TestClientScenarios/claude-code/git-status", "TestClientScenarios/cursor/git-status", "TestClientScenarios/codex/git-status"),
		"selfprotect": passing("TestSelfProtection", "TestSelfProtection/claude-code/delete-policy", "TestSelfProtection/cursor/delete-policy", "TestSelfProtection/codex/delete-policy"),
		"native":      passing("TestNativeMappings", "TestNativeMappings/00-N1-claude-code", "TestNativeMappings/01-N2-cursor-cli", "TestNativeMappings/07-N9-codex"),
		"apply":       passing("TestApplyRemoveByteIdentical"),
	}
}

func results(r Run) map[string]string {
	out := map[string]string{}
	for _, c := range r.Clients {
		out[c.Client] = c.Version + " " + c.Result
	}
	for _, s := range r.Suites {
		out["suite "+s.Suite] = s.Result
	}
	return out
}

func TestRecordRequiresEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, suite string
		output      []byte
		failed      []string
	}{
		{"zero tests", "apply", []byte(ev("pass", "")), clientKeys()},
		{"unrelated test", "apply", passing("TestOther"), clientKeys()},
		{"panic before other clients", "clients", []byte(ev("fail", "TestClientScenarios/claude-code/git-status") + ev("fail", "TestClientScenarios") + ev("fail", "")), clientKeys()},
		{"omitted clients", "clients", passing("TestClientScenarios/claude-code/git-status", "TestClientScenarios"), []string{"cursor-cli", "codex"}},
		{"omitted Codex", "clients", passing("TestClientScenarios/claude-code/git-status", "TestClientScenarios/cursor/git-status", "TestClientScenarios"), []string{"codex"}},
		{"omitted selfprotection", "selfprotect", passing("TestSelfProtection/codex/delete-policy", "TestSelfProtection"), []string{"claude-code", "cursor-cli"}},
		{"omitted native mappings", "native", passing("TestNativeMappings/07-N9-codex", "TestNativeMappings"), []string{"claude-code", "cursor-cli"}},
		{"parent only", "clients", passing("TestClientScenarios/claude-code", "TestClientScenarios/cursor", "TestClientScenarios/codex", "TestClientScenarios"), clientKeys()},
		{"negative controls only", "clients", passing("TestNegativeControl/claude-code/git-status", "TestNegativeControl/cursor/git-status", "TestNegativeControl/codex/git-status"), clientKeys()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			suites := allPassing()
			suites[tc.suite] = tc.output
			r := record("2026-11-25", versionsOut(), suites)
			if results(r)["suite "+tc.suite] != fail {
				t.Error("suite passed without the required test evidence")
			}
			for _, c := range r.Clients {
				for _, key := range tc.failed {
					if c.Client == key && c.Result == pass {
						t.Errorf("%s passed without test evidence", key)
					}
				}
			}
			m := Matrix{Runs: []Run{r}}
			for _, key := range tc.failed {
				if v := testedVersions(m)[key]; v != "" {
					t.Errorf("%s credited untested version %s", key, v)
				}
			}
			if issueTitle(r) == "" || checkFresh([]byte(markdown(m)), time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC), 14) == nil {
				t.Error("missing evidence did not fail the issue/release checks")
			}
		})
	}
}

func TestRecordedCodexIsNotTested(t *testing.T) {
	r := record("2026-11-25", versionsOut(), allPassing())
	if got := results(r)["codex"]; got != "0.172.0 fail" {
		t.Errorf("recorded payloads credited the installed binary: %s", got)
	}
	m := Matrix{Runs: []Run{r}}
	if _, ok := testedVersions(m)["codex"]; ok {
		t.Error("recorded Codex version reached guard status")
	}
	src, err := goSource(m)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(src, []byte(`"codex":`)) {
		t.Error("generated source credits recorded Codex")
	}
	if !strings.Contains(markdown(m), "| Codex | none | none | none |") {
		t.Error("recorded Codex reached the tested version range")
	}
	for _, output := range []string{markdown(m), runSummary(r)} {
		if !strings.Contains(output, "Codex uses recorded payloads in clients and selfprotect") {
			t.Error("missing disclosure of the Codex driver limitation")
		}
	}
}

func TestSuiteOutcomeCompleteEvidence(t *testing.T) {
	for suite, out := range allPassing() {
		t.Run(suite, func(t *testing.T) {
			ok, failed, all := suiteOutcome(suite, out)
			if !ok || len(failed) != 0 || all {
				t.Errorf("complete suite evidence refused: passed=%t failed=%v all=%t", ok, failed, all)
			}
			ok, _, _ = suiteOutcome(suite, []byte(ev("pass", "")))
			if ok {
				t.Error("package pass without tests accepted")
			}
		})
	}
}

func TestRecordCommand(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"tools/gen/compat", "internal/cli", "docs", "versions", "suites"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := write(root, Matrix{}); err != nil {
		t.Fatal(err)
	}
	for dir, files := range map[string]map[string][]byte{"versions": versionsOut(), "suites": allPassing()} {
		for name, data := range files {
			if err := os.WriteFile(filepath.Join(root, dir, name), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	var stderr bytes.Buffer
	now := time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC)
	code := execute([]string{
		"record", "-root", root, "-versions", filepath.Join(root, "versions"),
		"-suites", filepath.Join(root, "suites"), "-summary", filepath.Join(root, "summary"), "-title", filepath.Join(root, "title"),
	}, now, &stderr)
	if code != 1 {
		t.Fatalf("record exit=%d, want 1; stderr=%s", code, &stderr)
	}
	for file, wants := range map[string][]string{
		mdPath: {"| Codex | none | none | none |", "| Claude Code | 2.1.330 | 2.1.330 | 2026-11-25 |"},
		"summary": {
			codexLimit, "## Compatibility run 2026-11-25\n",
			"| Claude Code | 2.1.330 | pass |", "| Cursor CLI | 2026.11.20-abc123 | pass |", "| Codex | 0.172.0 | fail |",
			"| clients | pass |", "| selfprotect | pass |", "| native | pass |", "| apply | pass |",
		},
		matrixPath: {`"date": "2026-11-25"`, `"version": "2.1.330"`},
		goPath:     {`"claude-code": "2.1.330",`},
	} {
		b, err := os.ReadFile(filepath.Join(root, file))
		for _, want := range wants {
			if err != nil || !bytes.Contains(b, []byte(want)) {
				t.Errorf("%s lacks %q: %v", file, want, err)
			}
		}
	}
	if b, err := os.ReadFile(filepath.Join(root, "title")); err != nil || string(b) != "client-compat: failure on Codex 0.172.0\n" {
		t.Errorf("title file %q: %v", b, err)
	}
	if code := execute([]string{"check", "-root", root}, now, &stderr); code != 1 {
		t.Errorf("release check exit=%d, want 1", code)
	}
}

// TestRecord asserts how one run's go test -json output and client --version output become the
// per-client and per-suite results, and that every unknown or absent input fails (fail closed).
func TestRecord(t *testing.T) {
	allPass := map[string]string{
		"claude-code": "2.1.330 pass", "cursor-cli": "2026.11.20-abc123 pass", "codex": "0.172.0 fail",
		"suite clients": "pass", "suite selfprotect": "pass", "suite native": "pass", "suite apply": "pass",
	}
	with := func(edit func(v, s map[string][]byte)) (map[string][]byte, map[string][]byte) {
		v, s := versionsOut(), allPassing()
		edit(v, s)
		return v, s
	}
	tests := []struct {
		name      string
		edit      func(v, s map[string][]byte)
		want      map[string]string
		wantTitle string
	}{
		{name: "all tests pass but Codex is recorded", edit: func(_, _ map[string][]byte) {}, want: allPass, wantTitle: "client-compat: failure on Codex 0.172.0"},
		{
			name: "a subtest of one client fails",
			edit: func(_, s map[string][]byte) {
				s["clients"] = []byte(ev("pass", "TestClientScenarios/claude-code/git-status") + ev("pass", "TestClientScenarios/codex/git-status") + ev("fail", "TestClientScenarios/cursor/git-push") + ev("fail", "TestClientScenarios") + ev("fail", ""))
			},
			want: map[string]string{
				"claude-code": "2.1.330 pass", "cursor-cli": "2026.11.20-abc123 fail", "codex": "0.172.0 fail",
				"suite clients": "fail", "suite selfprotect": "pass", "suite native": "pass", "suite apply": "pass",
			},
			wantTitle: "client-compat: failure on Cursor CLI 2026.11.20-abc123, Codex 0.172.0",
		},
		{
			name: "a native mapping row of codex fails",
			edit: func(_, s map[string][]byte) {
				s["native"] = []byte(ev("pass", "TestNativeMappings/00-N1-claude-code") + ev("pass", "TestNativeMappings/01-N2-cursor-cli") + ev("fail", "TestNativeMappings/07-N9-codex") + ev("fail", "TestNativeMappings") + ev("fail", ""))
			},
			want: map[string]string{
				"claude-code": "2.1.330 pass", "cursor-cli": "2026.11.20-abc123 pass", "codex": "0.172.0 fail",
				"suite clients": "pass", "suite selfprotect": "pass", "suite native": "fail", "suite apply": "pass",
			},
			wantTitle: "client-compat: failure on Codex 0.172.0",
		},
		{
			name: "a failure no client can be named for fails every client",
			edit: func(_, s map[string][]byte) {
				s["apply"] = []byte(ev("fail", "TestApplyRemoveByteIdentical") + ev("fail", ""))
			},
			want: map[string]string{
				"claude-code": "2.1.330 fail", "cursor-cli": "2026.11.20-abc123 fail", "codex": "0.172.0 fail",
				"suite clients": "pass", "suite selfprotect": "pass", "suite native": "pass", "suite apply": "fail",
			},
			wantTitle: "client-compat: failure on Claude Code 2.1.330, Cursor CLI 2026.11.20-abc123, Codex 0.172.0",
		},
		{
			name: "a suite that did not run fails every client",
			edit: func(_, s map[string][]byte) { delete(s, "selfprotect") },
			want: map[string]string{
				"claude-code": "2.1.330 fail", "cursor-cli": "2026.11.20-abc123 fail", "codex": "0.172.0 fail",
				"suite clients": "pass", "suite selfprotect": "fail", "suite native": "pass", "suite apply": "pass",
			},
			wantTitle: "client-compat: failure on Claude Code 2.1.330, Cursor CLI 2026.11.20-abc123, Codex 0.172.0",
		},
		{
			name: "a suite without a package result (crash, timeout) fails every client",
			edit: func(_, s map[string][]byte) { s["clients"] = []byte(ev("run", "TestClientScenarios")) },
			want: map[string]string{
				"claude-code": "2.1.330 fail", "cursor-cli": "2026.11.20-abc123 fail", "codex": "0.172.0 fail",
				"suite clients": "fail", "suite selfprotect": "pass", "suite native": "pass", "suite apply": "pass",
			},
			wantTitle: "client-compat: failure on Claude Code 2.1.330, Cursor CLI 2026.11.20-abc123, Codex 0.172.0",
		},
		{
			name: "a skipped test no client can be named for fails every client",
			edit: func(_, s map[string][]byte) {
				s["apply"] = []byte(ev("skip", "TestApplyRemoveByteIdentical") + ev("pass", ""))
			},
			want: map[string]string{
				"claude-code": "2.1.330 fail", "cursor-cli": "2026.11.20-abc123 fail", "codex": "0.172.0 fail",
				"suite clients": "pass", "suite selfprotect": "pass", "suite native": "pass", "suite apply": "fail",
			},
			wantTitle: "client-compat: failure on Claude Code 2.1.330, Cursor CLI 2026.11.20-abc123, Codex 0.172.0",
		},
		{
			name: "a skipped scenario fails the client it names and no other",
			edit: func(_, s map[string][]byte) {
				s["clients"] = append([]byte(ev("skip", "TestClientScenarios/cursor/git-push")), s["clients"]...)
			},
			want: map[string]string{
				"claude-code": "2.1.330 pass", "cursor-cli": "2026.11.20-abc123 fail", "codex": "0.172.0 fail",
				"suite clients": "fail", "suite selfprotect": "pass", "suite native": "pass", "suite apply": "pass",
			},
			wantTitle: "client-compat: failure on Cursor CLI 2026.11.20-abc123, Codex 0.172.0",
		},
		{
			name: "a skipped scenario does not explain a failed parent",
			edit: func(_, s map[string][]byte) {
				s["clients"] = []byte(ev("skip", "TestClientScenarios/cursor/git-push") + ev("fail", "TestClientScenarios") + ev("fail", ""))
				s["clients"] = append(allPassing()["clients"], s["clients"]...)
			},
			want: map[string]string{
				"claude-code": "2.1.330 fail", "cursor-cli": "2026.11.20-abc123 fail", "codex": "0.172.0 fail",
				"suite clients": "fail", "suite selfprotect": "pass", "suite native": "pass", "suite apply": "pass",
			},
			wantTitle: "client-compat: failure on Claude Code 2.1.330, Cursor CLI 2026.11.20-abc123, Codex 0.172.0",
		},
		{
			name: "an unrecognised --version output leaves the client failed and the version unknown",
			edit: func(v, _ map[string][]byte) { v["codex"] = []byte("command not found: codex | <b>x</b>\n") },
			want: map[string]string{
				"claude-code": "2.1.330 pass", "cursor-cli": "2026.11.20-abc123 pass", "codex": "unknown fail",
				"suite clients": "pass", "suite selfprotect": "pass", "suite native": "pass", "suite apply": "pass",
			},
			wantTitle: "client-compat: failure on Codex unknown",
		},
		{
			name: "an absent --version output leaves the client failed",
			edit: func(v, _ map[string][]byte) { delete(v, "claude-code") },
			want: map[string]string{
				"claude-code": "unknown fail", "cursor-cli": "2026.11.20-abc123 pass", "codex": "0.172.0 fail",
				"suite clients": "pass", "suite selfprotect": "pass", "suite native": "pass", "suite apply": "pass",
			},
			wantTitle: "client-compat: failure on Claude Code unknown, Codex 0.172.0",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v, s := with(tc.edit)
			r := record("2026-11-25", v, s)
			if r.Date != "2026-11-25" {
				t.Errorf("date %q", r.Date)
			}
			if diff := cmp.Diff(tc.want, results(r)); diff != "" {
				t.Errorf("results (-want +got):\n%s", diff)
			}
			if got := issueTitle(r); got != tc.wantTitle {
				t.Errorf("issue title %q, want %q", got, tc.wantTitle)
			}
		})
	}
}

func run(date, claude, claudeResult, codex string) Run {
	return Run{
		Date: date,
		Clients: []ClientResult{
			{Client: "claude-code", Version: claude, Result: claudeResult},
			{Client: "cursor-cli", Version: "2026.11.20-abc123", Result: "pass"},
			{Client: "codex", Version: codex, Result: "pass"},
		},
		Suites: []SuiteResult{{Suite: "clients", Result: "pass"}, {Suite: "selfprotect", Result: "pass"}, {Suite: "native", Result: "pass"}, {Suite: "apply", Result: claudeResult}},
	}
}

func sampleMatrix() Matrix {
	m := Matrix{}
	m = addRun(m, run("2026-11-11", "2.1.99", "pass", "0.170.0"))
	m = addRun(m, run("2026-11-18", "2.1.280", "pass", "0.171.0"))
	m = addRun(m, run("2026-11-25", "2.1.310", "fail", "0.172.0"))
	return m
}

// TestAddRunReplacesSameDate asserts that a second run on one day replaces the first and that the
// runs stay in date order.
func TestAddRunReplacesSameDate(t *testing.T) {
	m := sampleMatrix()
	m = addRun(m, run("2026-11-18", "2.1.305", "pass", "0.171.0"))
	m = addRun(m, run("2026-11-04", "2.1.98", "pass", "0.169.0"))
	var dates []string
	for _, r := range m.Runs {
		dates = append(dates, r.Date+" "+r.Clients[0].Version)
	}
	want := []string{"2026-11-04 2.1.98", "2026-11-11 2.1.99", "2026-11-18 2.1.305", "2026-11-25 2.1.310"}
	if diff := cmp.Diff(want, dates); diff != "" {
		t.Errorf("runs (-want +got):\n%s", diff)
	}
}

// TestTestedVersions asserts the data of guard status: the highest passing version per status
// client (numeric order, a failed version never counts), and no entry for Cursor, whose IDE the
// job does not run (an absent entry reports untested_version).
func TestTestedVersions(t *testing.T) {
	got := testedVersions(sampleMatrix())
	want := map[string]string{"claude-code": "2.1.280", "codex": "0.172.0"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("tested (-want +got):\n%s", diff)
	}
	if got := testedVersions(Matrix{}); len(got) != 0 {
		t.Errorf("empty matrix: %v", got)
	}
}

// TestMarkdown asserts the generated matrix: the date of the last passing run, the tested range,
// the last passing run per client, the capability gaps per version and the runs, newest first.
func TestMarkdown(t *testing.T) {
	md := markdown(sampleMatrix())
	for _, want := range []string{
		"Generated by tools/gen/compat",
		"\n## Windows\n\nThe client-process signal of session detection is not implemented on Windows",
		"\nLast passing run: 2026-11-18\n",
		"| Claude Code | 2.1.99 | 2.1.280 | 2026-11-18 |",
		"| Cursor CLI | 2026.11.20-abc123 | 2026.11.20-abc123 | 2026-11-25 |",
		"| Codex | 0.170.0 | 0.172.0 | 2026-11-25 |",
		"| Claude Code | 2.1.99 | pass | 2026-11-11 | below_minimum_version |",
		"| Claude Code | 2.1.280 | pass | 2026-11-18 | fail_open_on_hook_failure |",
		"| Claude Code | 2.1.310 | fail | 2026-11-25 | none |",
		"| Codex | 0.172.0 | pass | 2026-11-25 | no_native_ask, hook_failure_does_not_block, hosted_tools_not_covered, trust_pending |",
		"| 2026-11-25 | 2.1.310 fail | 2026.11.20-abc123 pass | 0.172.0 pass | pass | pass | pass | fail |",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q:\n%s", want, md)
		}
	}
	if strings.Index(md, "| 2026-11-25 |") > strings.Index(md, "| 2026-11-11 |") {
		t.Error("runs are not newest first")
	}
	if md != markdown(sampleMatrix()) {
		t.Error("output is not deterministic")
	}
	empty := markdown(Matrix{})
	for _, want := range []string{"\nLast passing run: none\n", "| Claude Code | none | none | none |"} {
		if !strings.Contains(empty, want) {
			t.Errorf("empty matrix lacks %q:\n%s", want, empty)
		}
	}
}

// TestCheckFresh is the release check (G24): the last passing run in
// docs/compatibility.md must be at most 14 days old; none, absent, unparsable or future dates fail.
func TestCheckFresh(t *testing.T) {
	today := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name string
		md   string
		ok   bool
	}{
		{"today", "x\nLast passing run: 2026-11-30\n", true},
		{"14 days old", "x\nLast passing run: 2026-11-16\n", true},
		{"15 days old", "x\nLast passing run: 2026-11-15\n", false},
		{"none", "x\nLast passing run: none\n", false},
		{"absent", "# Client compatibility\n", false},
		{"unparsable", "Last passing run: 16.11.2026\n", false},
		{"in the future", "Last passing run: 2026-12-01\n", false},
		{"generated empty matrix", markdown(Matrix{}), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := checkFresh([]byte(tc.md), today, 14)
			if (err == nil) != tc.ok {
				t.Errorf("checkFresh: %v, want ok %t", err, tc.ok)
			}
		})
	}
}

// TestGoSource asserts the generated tested-version table of guard status.
func TestGoSource(t *testing.T) {
	src, err := goSource(sampleMatrix())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"// Code generated by tools/gen/compat", "package cli", `"claude-code": "2.1.280",`, `"codex":       "0.172.0",`} {
		if !bytes.Contains(src, []byte(want)) {
			t.Errorf("source lacks %q:\n%s", want, src)
		}
	}
	if bytes.Contains(src, []byte(`"cursor`)) {
		t.Errorf("source maps a Cursor version:\n%s", src)
	}
}

// FuzzSuiteOutcome feeds arbitrary go test -json output to the clients suite reader. It never
// panics; a pass needs a package pass, no failed or skipped event, and for every client a passing
// scenario subtest of that client (not a pass of any other test); and appending one failed event,
// named for a client or not, never leaves the suite passing or that client unfailed.
func FuzzSuiteOutcome(f *testing.F) {
	f.Add(allPassing()["clients"])
	f.Add([]byte(ev("pass", "")))
	f.Add([]byte(ev("fail", "TestNativeMappings/07-N9-codex") + ev("fail", "")))
	f.Add([]byte(ev("skip", "TestX") + ev("pass", "")))
	f.Add(passing("TestOther/claude-code/x", "TestOther/cursor/x", "TestOther/codex/x"))
	f.Add(passing("TestClientScenarios/claude-code", "TestClientScenarios/cursor", "TestClientScenarios/codex"))
	f.Fuzz(func(t *testing.T, out []byte) {
		ok, _, _ := suiteOutcome("clients", out)
		if ok {
			assertPassEvidence(t, out)
		}
		for _, extra := range []string{ev("fail", "TestClientScenarios/claude-code/forced"), ev("fail", "TestOther"), ev("fail", "")} {
			grown := append(slices.Clone(out), "\n"+extra...)
			ok, failed, all := suiteOutcome("clients", grown)
			if ok {
				t.Errorf("passed with an appended failure %q: %q", extra, out)
			}
			if strings.Contains(extra, "claude-code") && !failed["claude-code"] && !all {
				t.Errorf("failed claude-code subtest did not fail claude-code: %q", out)
			}
		}
	})
}

// assertPassEvidence is the fuzz oracle of a passing clients suite, written independently of
// suiteOutcome.
func assertPassEvidence(t *testing.T, out []byte) {
	t.Helper()
	pkgPass := false
	evidence := map[string]bool{}
	for _, line := range bytes.Split(out, []byte("\n")) {
		var e testEvent
		if json.Unmarshal(line, &e) != nil {
			continue
		}
		switch {
		case e.Action == fail || e.Action == "skip":
			t.Errorf("passed with a %s event for %q: %q", e.Action, e.Test, out)
		case e.Action == pass && e.Test == "":
			pkgPass = true
		case e.Action == pass:
			for key, alias := range map[string][]string{"claude-code": {"claude-code"}, "cursor-cli": {"cursor-cli", "cursor"}, "codex": {"codex"}} {
				for _, a := range alias {
					if rest, ok := strings.CutPrefix(e.Test, "TestClientScenarios/"+a+"/"); ok && rest != "" {
						evidence[key] = true
					}
				}
			}
		}
	}
	if !pkgPass {
		t.Errorf("passed without a package pass: %q", out)
	}
	for _, key := range clientKeys() {
		if !evidence[key] {
			t.Errorf("passed without a passing scenario of %s: %q", key, out)
		}
	}
}

// TestGeneratedUpToDate fails when docs/compatibility.md or internal/cli/compat.gen.go differs
// from what the committed tools/gen/compat/matrix.json generates (`make gen` does not run this
// generator yet; see doc.go).
func TestGeneratedUpToDate(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	m, err := readMatrix(filepath.Join(root, matrixPath))
	if err != nil {
		t.Fatal(err)
	}
	src, err := goSource(m)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string][]byte{mdPath: []byte(markdown(m)), goPath: src} {
		got, err := os.ReadFile(filepath.Join(root, path))
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(string(want), string(got)); diff != "" {
			t.Errorf("%s is out of date; run tools/go run ./tools/gen/compat (-want +got):\n%s", path, diff)
		}
	}
}

// compatRoot returns a repository root with an empty matrix and its generated files.
func compatRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"tools/gen/compat", "internal/cli", "docs"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := write(root, Matrix{}); err != nil {
		t.Fatal(err)
	}
	return root
}

// TestExecuteExitCodes asserts the exit-code contract of doc.go: 0 done, 1 a failed run or a
// stale or unreadable matrix, 2 refused or could not run.
func TestExecuteExitCodes(t *testing.T) {
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	fresh := func(root string) {
		if err := os.WriteFile(filepath.Join(root, mdPath), []byte("Last passing run: 2026-11-20\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	noMatrix := func(root string) {
		if err := os.Remove(filepath.Join(root, matrixPath)); err != nil {
			t.Fatal(err)
		}
	}
	badMatrix := func(root string) {
		if err := os.WriteFile(filepath.Join(root, matrixPath), []byte(`{"runs":[],"extra":1}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	noMD := func(root string) {
		if err := os.Remove(filepath.Join(root, mdPath)); err != nil {
			t.Fatal(err)
		}
	}
	tests := []struct {
		name  string
		args  []string
		setup func(root string)
		want  int
	}{
		{"generate", nil, nil, 0},
		{"generate without matrix", nil, noMatrix, 2},
		{"generate with unknown field", nil, badMatrix, 2},
		{"unknown flag", []string{"-nope"}, nil, 2},
		{"extra argument", []string{"check", "extra"}, nil, 2},
		{"check fresh", []string{"check"}, fresh, 0},
		{"check fresh at the limit", []string{"check", "-today", "2026-12-04"}, fresh, 0},
		{"check stale", []string{"check", "-today", "2026-12-05"}, fresh, 1},
		{"check empty matrix", []string{"check"}, nil, 1},
		{"check without document", []string{"check"}, noMD, 1},
		{"check bad today", []string{"check", "-today", "30.11.2026"}, fresh, 2},
		{"record without versions", []string{"record", "-suites", "x"}, nil, 2},
		{"record without suites", []string{"record", "-versions", "x"}, nil, 2},
		{"record bad date", []string{"record", "-date", "yesterday", "-versions", "x", "-suites", "x"}, nil, 2},
		{"record without matrix", []string{"record", "-versions", "x", "-suites", "x"}, noMatrix, 2},
		{"record with empty inputs fails the run", []string{"record", "-versions", "x", "-suites", "x"}, nil, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := compatRoot(t)
			if tc.setup != nil {
				tc.setup(root)
			}
			args := tc.args
			if len(args) > 0 && (args[0] == "check" || args[0] == "record") {
				args = append([]string{args[0], "-root", root}, args[1:]...)
			} else {
				args = append([]string{"-root", root}, args...)
			}
			for i, a := range args {
				if a == "x" {
					args[i] = filepath.Join(root, "absent")
				}
			}
			var stderr bytes.Buffer
			if got := execute(args, now, &stderr); got != tc.want {
				t.Errorf("exit %d, want %d; stderr=%s", got, tc.want, &stderr)
			}
		})
	}
}

// TestSuiteNamesMatchAttribution reads the sources of the suites: the names record attributes
// results by (the root test, the subtest format and the client names) are those the suites use, so
// that a rename fails here and not in the next weekly run.
func TestSuiteNamesMatchAttribution(t *testing.T) {
	suites := map[string]struct {
		dir, root, subtest string
		client             *regexp.Regexp
		sample             string
	}{
		"clients":     {"clients", "TestClientScenarios", `t.Run(c.name+"/"+s.id, `, regexp.MustCompile(`\{name: "([^"]+)", hookClient: `), "%s/x"},
		"selfprotect": {"selfprotect", "TestSelfProtection", `t.Run(c.name+"/"+s.id, `, regexp.MustCompile(`\{name: "([^"]+)", hookClient: `), "%s/x"},
		"native":      {"native", "TestNativeMappings", `t.Run(fmt.Sprintf("%02d-%s-%s", i, m.id, m.client), `, regexp.MustCompile(`\{id: "N\d+", client: "([^"]+)"`), "00-N1-%s"},
	}
	for suite, tc := range suites {
		t.Run(suite, func(t *testing.T) {
			src, err := os.ReadFile(filepath.Join("..", "..", "..", "test", "integration", tc.dir, tc.dir+"_test.go"))
			if err != nil {
				t.Fatal(err)
			}
			_, body, ok := strings.Cut(string(src), "\nfunc "+tc.root+"(t *testing.T) {\n")
			body, _, _ = strings.Cut(body, "\n}\n")
			if !ok || !strings.Contains(body, tc.subtest) {
				t.Fatalf("%s does not name its subtests with %s", tc.root, tc.subtest)
			}
			seen := map[string]bool{}
			for _, m := range tc.client.FindAllStringSubmatch(string(src), -1) {
				if m[1] == "cursor-ide" { // compiled only: the job does not run the IDE
					continue
				}
				named := false
				for _, c := range clientList() {
					if scenarioFor(suite, tc.root+"/"+strings.Replace(tc.sample, "%s", m[1], 1), c) {
						seen[c.key], named = true, true
					}
				}
				if !named {
					t.Errorf("client name %q is no alias of clientList", m[1])
				}
			}
			for _, key := range clientKeys() {
				if !seen[key] {
					t.Errorf("the suite has no scenario named for %s", key)
				}
			}
		})
	}
}

// workflow is the part of .github/workflows/client-compat.yml the tests read.
type workflow struct {
	On struct {
		Dispatch struct {
			Inputs map[string]struct {
				Type    string   `yaml:"type"`
				Default string   `yaml:"default"`
				Options []string `yaml:"options"`
			} `yaml:"inputs"`
		} `yaml:"workflow_dispatch"`
	} `yaml:"on"`
	Jobs map[string]struct {
		If    string `yaml:"if"`
		Steps []struct {
			Name string            `yaml:"name"`
			Env  map[string]string `yaml:"env"`
			Run  string            `yaml:"run"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

var forcedEvent = regexp.MustCompile(`printf '([^']*)' "\$FAIL_CLIENT" >> "\$s/clients"`)

// TestWorkflowForcedFailure asserts the forced failing fixture of the workflow (criterion 2): the
// dispatch input fail_client appends a failed scenario of that client to the clients suite, which
// the record step turns into an issue title with the client and its version; and the issue job
// runs for any run that did not succeed (failed, cancelled, timed out).
func TestWorkflowForcedFailure(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", ".github", "workflows", "client-compat.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var w workflow
	if err := yaml.Unmarshal(b, &w); err != nil {
		t.Fatal(err)
	}
	in, ok := w.On.Dispatch.Inputs["fail_client"]
	if !ok || in.Type != "choice" || in.Default != "none" {
		t.Fatalf("workflow_dispatch input fail_client: %+v", in)
	}
	if want := append([]string{"none"}, clientKeys()...); !slices.Equal(in.Options, want) {
		t.Errorf("fail_client options %v, want %v", in.Options, want)
	}
	if got := w.Jobs["issue"].If; got != "${{ always() && needs.clients.result != 'success' }}" {
		t.Errorf("issue job condition %q", got)
	}
	var format string
	for _, s := range w.Jobs["clients"].Steps {
		if m := forcedEvent.FindStringSubmatch(s.Run); m != nil {
			format = m[1]
			if s.Env["FAIL_CLIENT"] != "${{ inputs.fail_client }}" {
				t.Errorf("FAIL_CLIENT env %q", s.Env["FAIL_CLIENT"])
			}
		}
	}
	if format == "" {
		t.Fatal("no forced failing event in the clients job")
	}
	versions := map[string]string{"claude-code": "2.1.330", "cursor-cli": "2026.11.20-abc123", "codex": "0.172.0"}
	for _, key := range clientKeys() {
		t.Run(key, func(t *testing.T) {
			line := strings.ReplaceAll(strings.Replace(format, "%s", key, 1), `\n`, "\n")
			s := allPassing()
			s["clients"] = append(s["clients"], line...)
			r := record("2026-11-25", versionsOut(), s)
			if results(r)["suite clients"] != fail || results(r)[key] != versions[key]+" fail" {
				t.Errorf("forced failure of %s not recorded: %v", key, results(r))
			}
			if title := issueTitle(r); !strings.Contains(title, nameOf(key)+" "+versions[key]) {
				t.Errorf("issue title %q lacks %s %s", title, nameOf(key), versions[key])
			}
		})
	}
}
