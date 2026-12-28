// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package securitytxt_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/tools/repo-checks/securitytxt"
)

type workflowStep struct {
	Name string            `yaml:"name"`
	Run  string            `yaml:"run"`
	Env  map[string]string `yaml:"env"`
}

// scriptStep returns the named step of securitytxt.yml, which has a run script.
func scriptStep(t *testing.T, job, step string) workflowStep {
	t.Helper()

	var workflow struct {
		Jobs map[string]struct {
			Steps []workflowStep `yaml:"steps"`
		} `yaml:"jobs"`
	}

	if err := yaml.Unmarshal(read(t, "../../../.github/workflows/securitytxt.yml"), &workflow); err != nil {
		t.Fatal(err)
	}

	for _, s := range workflow.Jobs[job].Steps {
		if s.Name == step && s.Run != "" {
			return s
		}
	}

	t.Fatalf("securitytxt.yml has no script in job %s, step %q", job, step)

	return workflowStep{}
}

// runScript runs script with bash and the given tool doubles, without network.
// It returns the calls the doubles recorded, the output and whether it exited 0.
func runScript(t *testing.T, script string, doubles map[string]string, env ...string) (trace, output string, ok bool) {
	t.Helper()

	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")

	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}

	for name, body := range doubles {
		body = "#!/bin/sh\nset -eu\nprintf '" + name + " %s\\n' \"$*\" >> \"$TRACE\"\n" + body
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	traceFile := filepath.Join(dir, "trace")
	if err := os.WriteFile(traceFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.CommandContext(t.Context(), "bash", "--noprofile", "--norc", "-euc", script)
	cmd.Dir = dir
	cmd.Env = append([]string{"PATH=" + bin + ":/usr/bin:/bin", "TRACE=" + traceFile, "RUNNER_TEMP=" + dir}, env...)
	out, err := cmd.CombinedOutput()

	return string(read(t, traceFile)), string(out), err == nil
}

// A failed run opens an issue unless one with exactly this title is open. A
// listing that fails must not swallow the alarm: a second issue is better than
// none.
func TestIssueStepOpensAnIssue(t *testing.T) {
	t.Parallel()

	const title = "securitytxt: security.txt is missing, invalid or expires within 30 days"

	script := scriptStep(t, "issue", "Open an issue unless one is open").Run
	gh := map[string]string{"gh": `case "$2" in
list) printf '%s' "$OPEN"; exit "$LIST_EXIT" ;;
create) exit "$CREATE_EXIT" ;;
esac
`}

	for _, tc := range []struct {
		name, open, listExit, createExit string
		created, ok                      bool
	}{
		{"none open", "", "0", "0", true, true},
		{"already open", "another issue\n" + title + "\n", "0", "0", false, true},
		{"only a similar title", "Re: " + title + "\n", "0", "0", true, true},
		{"the listing fails", "", "1", "0", true, true},
		{"the creation fails", "", "0", "1", true, false},
	} {
		trace, output, ok := runScript(t, script, gh, "OPEN="+tc.open, "LIST_EXIT="+tc.listExit,
			"CREATE_EXIT="+tc.createExit, "RUN_URL=https://example.com/run/1")

		created := strings.Contains(trace, "gh issue create --title "+title)
		if created != tc.created || ok != tc.ok {
			t.Errorf("%s: created = %v, exit 0 = %v; want %v and %v\n%s%s", tc.name, created, ok, tc.created, tc.ok, trace, output)
		}
	}
}

// The published check does nothing until the site is marked as published;
// then a failed download or a failed check fails the step, and the media type
// the server sent and the URL reach the check.
func TestPublishedStep(t *testing.T) {
	t.Parallel()

	const location = "https://example.com/.well-known/security.txt"

	script := scriptStep(t, "published", "Fetch and check the published security.txt").Run
	doubles := map[string]string{
		"curl": `if [ "$CURL_EXIT" != 0 ]; then exit "$CURL_EXIT"; fi
printf '%s' 'text/plain; charset=utf-8'
`,
		"go": `exit "$CHECK_EXIT"
`,
	}

	for _, tc := range []struct {
		name, published, curlExit, checkExit string
		calls                                int
		ok                                   bool
	}{
		{"not published", "", "0", "0", 0, true},
		{"valid", "true", "0", "0", 2, true},
		{"unreachable", "true", "22", "0", 1, false},
		{"invalid", "true", "0", "1", 2, false},
	} {
		trace, output, ok := runScript(t, script, doubles, "PUBLISHED="+tc.published, "CURL_EXIT="+tc.curlExit,
			"CHECK_EXIT="+tc.checkExit, "URL="+location)

		if calls := strings.Count(trace, "\n"); calls != tc.calls || ok != tc.ok {
			t.Errorf("%s: %d calls, exit 0 = %v; want %d and %v\n%s%s", tc.name, calls, ok, tc.calls, tc.ok, trace, output)
		}

		if tc.calls == 2 && !strings.Contains(trace, " -content-type text/plain; charset=utf-8 ") {
			t.Errorf("%s: the check does not get the media type:\n%s", tc.name, trace)
		}

		if tc.calls == 2 && !strings.Contains(trace, " -url "+location+" ") {
			t.Errorf("%s: the check does not get the URL:\n%s", tc.name, trace)
		}
	}
}

// The workflow fetches the location the committed file names as canonical, so
// that a change of the domain in one place only is seen before the schedule.
func TestPublishedURLIsCanonical(t *testing.T) {
	t.Parallel()

	location := scriptStep(t, "published", "Fetch and check the published security.txt").Env["URL"]
	if text := securitytxt.CheckCanonical(read(t, committed), location); text != "" {
		t.Errorf("URL %q of securitytxt.yml: %s", location, text)
	}
}
