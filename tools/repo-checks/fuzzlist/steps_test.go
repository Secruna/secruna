// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package fuzzlist

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"go.yaml.in/yaml/v3"
)

const fuzzedLog = `fuzz: elapsed: 0s, gathering baseline coverage: 0/9 completed
fuzz: elapsed: 3s, execs: 100 (33/sec), new interesting: 1 (total: 10)
fuzz: elapsed: 6s, execs: 250 (50/sec), new interesting: 2 (total: 11)
PASS
`

// runStep runs a step script as the runner does (bash -e) in dir, with the
// tool doubles first on PATH, and returns its output and whether it passed.
func runStep(t *testing.T, dir, script string, doubles map[string]string, env ...string) (string, bool) {
	t.Helper()

	bin := t.TempDir()
	for name, body := range doubles {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\nset -eu\n"+body), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	cmd := exec.CommandContext(t.Context(), "bash", "-e", "-c", script)
	cmd.Dir = dir
	cmd.Env = append([]string{"PATH=" + bin + ":/usr/bin:/bin", "RUNNER_TEMP=" + bin}, env...)

	out, err := cmd.CombinedOutput()

	return string(out), err == nil
}

// repositoryWorkflow reads a workflow of this repository into out.
func repositoryWorkflow(t *testing.T, file string, out any) {
	t.Helper()

	content, err := os.ReadFile(filepath.Join("..", "..", "..", filepath.FromSlash(file)))
	if err != nil {
		t.Fatal(err)
	}

	if err := yaml.Unmarshal(content, out); err != nil {
		t.Fatal(err)
	}
}

// The fuzz step of both jobs prints the last execution count and fails when
// go test fails, fuzzes nothing or reports no execution.
func TestFuzzStepScript(t *testing.T) {
	t.Parallel()

	for _, job := range []struct{ file, name, time string }{
		{ciWorkflow, smokeJob, smokeTime},
		{nightlyWorkflow, nightlyJob, nightlyTime},
	} {
		var w workflow

		repositoryWorkflow(t, job.file, &w)

		script := ""

		for _, s := range w.Jobs[job.name].Steps {
			if s.fuzzes(job.time) {
				script = s.Run
			}
		}

		if script == "" {
			t.Fatalf("%s job %s has no fuzz step", job.file, job.name)
		}

		for _, tc := range []struct {
			name, log, exit string
			ok              bool
		}{
			{"fuzzed", fuzzedLog, "0", true},
			{"crash after executions", fuzzedLog + "--- FAIL: FuzzA\n", "1", false},
			{"nothing to fuzz", "testing: warning: no fuzz tests to fuzz\nPASS\n", "0", false},
			{"no execution count", "PASS\n", "0", false},
		} {
			t.Run(job.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				out, ok := runStep(t, t.TempDir(), script,
					map[string]string{"go": "printf '%s' \"$LOG\"\nexit \"$CODE\"\n"},
					"TARGET=FuzzA", "PACKAGE=./a", "LOG="+tc.log, "CODE="+tc.exit)
				if ok != tc.ok {
					t.Fatalf("passed = %t, want %t; output:\n%s", ok, tc.ok, out)
				}

				const count = "./a FuzzA: fuzz: elapsed: 6s, execs: 250 "
				if tc.ok && !strings.Contains(out, count) {
					t.Errorf("output lacks %q:\n%s", count, out)
				}
			})
		}
	}
}

// The failing input reaches the log as hexadecimal only: its bytes can
// neither be read as text nor as a runner command.
func TestFailingInputIsPrintedAsHex(t *testing.T) {
	t.Parallel()

	var w workflow

	repositoryWorkflow(t, nightlyWorkflow, &w)

	script := ""

	for _, s := range w.Jobs[nightlyJob].Steps {
		if s.If == "failure()" {
			script = s.Run
		}
	}

	if script == "" {
		t.Fatal("the nightly job has no step that runs on failure()")
	}

	dir := tree(t, map[string]string{"a/testdata/fuzz/FuzzA/0123": "\n::warning::acme-key\n"})

	out, ok := runStep(t, dir, "git init -q . && "+script, nil, "PACKAGE=./a", "HOME="+dir)
	// GNU od puts one space between the bytes, the od of macOS two.
	dump := strings.Join(strings.Fields(out), " ")
	if !ok || !strings.Contains(dump, "== a/testdata/fuzz/FuzzA/0123") || !strings.Contains(dump, "0a 3a 3a 77 61 72 6e") {
		t.Fatalf("passed = %t, want the hex dump of the input; output:\n%s", ok, out)
	}

	if strings.Contains(out, "::") || strings.Contains(out, "acme") {
		t.Errorf("the input is in the log as text:\n%s", out)
	}
}

// ghDouble records each call as one line and answers issue list with OPEN;
// the subcommand named by FAIL fails.
const ghDouble = `printf '%s\n' "$*" >> "$TRACE"
if [ "$1 $2" = "$FAIL" ]; then exit 1; fi
if [ "$1 $2" = 'issue list' ]; then printf '%s' "$OPEN"; fi
`

// Every nightly run that did not succeed, scheduled or manual, is reported
// with issues: write only: in the open labelled issue, else in a new one.
func TestReportJob(t *testing.T) {
	t.Parallel()

	var w struct {
		Permissions map[string]string `yaml:"permissions"`
		Jobs        map[string]struct {
			If          string            `yaml:"if"`
			Needs       []string          `yaml:"needs"`
			Permissions map[string]string `yaml:"permissions"`
			Steps       []step            `yaml:"steps"`
		} `yaml:"jobs"`
	}

	repositoryWorkflow(t, nightlyWorkflow, &w)

	report := w.Jobs["report"]
	if w.Permissions == nil || len(w.Permissions) > 0 {
		t.Errorf("top-level permissions = %v, want {}", w.Permissions)
	}

	if diff := cmp.Diff(map[string]string{"issues": "write"}, report.Permissions); diff != "" {
		t.Errorf("permissions of the job report (-want +got):\n%s", diff)
	}

	if diff := cmp.Diff([]string{nightlyJob}, report.Needs); diff != "" {
		t.Errorf("needs of the job report (-want +got):\n%s", diff)
	}

	if want := "${{ always() && needs.fuzz.result != 'success' }}"; report.If != want {
		t.Errorf("if of the job report = %q, want %q", report.If, want)
	}

	script := ""

	for _, s := range report.Steps {
		if s.Env["GH_TOKEN"] != "" {
			script = s.Run
		}
	}

	if script == "" {
		t.Fatal("the job report has no step with GH_TOKEN")
	}

	const url = "https://example.com/runs/1"

	for _, tc := range []struct {
		name, open, fail string
		want             string // the last gh call starts with this
		ok               bool
	}{
		{name: "no open issue", want: "issue create --title Nightly fuzz run failed --label fuzz-nightly --body ", ok: true},
		{name: "an open issue", open: "7", want: "issue comment 7 --body ", ok: true},
		{name: "the label cannot be created", fail: "label create", want: "label create fuzz-nightly "},
		{name: "the open issues cannot be listed", fail: "issue list", want: "issue list --label fuzz-nightly --state open "},
		{name: "the issue cannot be created", fail: "issue create", want: "issue create "},
		{name: "the comment cannot be added", open: "7", fail: "issue comment", want: "issue comment 7 "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			trace := filepath.Join(t.TempDir(), "trace")

			out, ok := runStep(t, t.TempDir(), script, map[string]string{"gh": ghDouble},
				"TRACE="+trace, "OPEN="+tc.open, "FAIL="+tc.fail, "RUN_URL="+url, "GH_REPO=acme/app")
			if ok != tc.ok {
				t.Fatalf("passed = %t, want %t; output:\n%s", ok, tc.ok, out)
			}

			calls, err := os.ReadFile(trace)
			if err != nil {
				t.Fatal(err)
			}

			lines := strings.Split(strings.TrimSpace(string(calls)), "\n")

			last := lines[len(lines)-1]
			if !strings.HasPrefix(last, tc.want) || tc.ok && !strings.Contains(last, url) {
				t.Errorf("last gh call = %q, want %q and the run", last, tc.want)
			}
		})
	}
}
