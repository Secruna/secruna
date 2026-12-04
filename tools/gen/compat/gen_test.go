// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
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
	for file, want := range map[string]string{
		mdPath:    "| Codex | none | none | none |",
		"summary": codexLimit,
		"title":   "client-compat: failure on Codex 0.172.0\n",
	} {
		b, err := os.ReadFile(filepath.Join(root, file))
		if err != nil || !bytes.Contains(b, []byte(want)) {
			t.Errorf("%s lacks %q: %v", file, want, err)
		}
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
			name: "a skipped test is not a pass",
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

// FuzzSuiteOutcome feeds arbitrary go test -json output to the suite reader: it never panics, and
// output without a package pass never passes (fail closed).
func FuzzSuiteOutcome(f *testing.F) {
	f.Add(allPassing()["clients"])
	f.Add([]byte(ev("pass", "")))
	f.Add([]byte(ev("fail", "TestNativeMappings/07-N9-codex") + ev("fail", "")))
	f.Add([]byte(ev("skip", "TestX") + ev("pass", "")))
	f.Fuzz(func(t *testing.T, out []byte) {
		ok, _, _ := suiteOutcome("clients", out)
		if ok && !bytes.Contains(out, []byte(`"pass"`)) {
			t.Errorf("passed without a pass event: %q", out)
		}
	})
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
