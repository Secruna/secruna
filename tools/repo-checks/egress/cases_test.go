// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/cli"
	"go.yaml.in/yaml/v3"
)

// The command fixtures must exercise usable CLI paths, not merely exit after
// a usage error. This CLI integration test fixes the decision date with --today;
// product runtime timestamps are not compared. Pure parser tests use no clock.
func TestCommandCases(t *testing.T) {
	// Keep Control request coverage under this already registered requirement test.
	t.Run("Control request recording", TestControlRequestRecording)
	t.Run("Control destination boundary", TestControlDestinationBoundary)
	ctx := context.Background()
	doc, err := os.ReadFile("../../../PRIVACY.md")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := parsePrivacy(string(doc))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := fixture(ctx, dir); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	// Version detection must not execute clients installed on the test host.
	t.Setenv("PATH", filepath.Join(dir, "home"))
	for _, key := range []string{"HOME", "SECRUNA_HOME", "XDG_CONFIG_HOME", "CLAUDE_CONFIG_DIR", "CODEX_HOME", "CURSOR_CONFIG_DIR", "VSCODE_PORTABLE", "VSCODE_APPDATA"} {
		t.Setenv(key, filepath.Join(dir, "home"))
	}
	// As in traceEnv: the Guard commands read the fixture policy from SECRUNA_HOME.
	t.Setenv("SECRUNA_HOME", filepath.Join(dir, "home", ".secruna"))
	// otherInvocations runs through cli.Run here; its `guard hook` case takes
	// the hook fast path of cmd/secruna only in the traced real binary.
	for _, name := range []string{"--help", "--version", "help", "feed", "feed status", "mcp", "mcp serve", "rules", "rules list", "rules show", "rules test", "scan", "version", "login", "logout", "sync", "guard", "guard apply", "guard status", "guard init", "guard validate", "guard test", "guard log", "guard report", "guard explain", "guard doctor", "guard trust", "guard pause", "guard except", "guard except add", "guard except list", "guard except remove", otherInvocations} {
		if err := documented(rows, name); err != nil {
			t.Fatal(err)
		}
		commands, err := cases(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, command := range commands {
			t.Run(strings.Join(command.args, " "), func(t *testing.T) {
				out := newCappedBuffer(command.await)
				if command.stdin != "" {
					withStdin(ctx, t, command, out)
				}
				var errOut bytes.Buffer
				code := cli.Run(ctx, command.args, out, &errOut, cli.Build{Version: "0.0.0-test", Commit: "unknown", Date: "unknown"})
				if code != command.code && !slices.Contains(command.codes, code) {
					t.Fatalf("exit %d, want %d; stderr: %s", code, command.code, errOut.String())
				}
				if !command.complete(out.String() + errOut.String()) {
					t.Fatalf("command did not reach expected path: %s%s", out.String(), errOut.String())
				}
				// The scripted MCP client must reach a completed scan_path,
				// list_findings and explain_rule call, not only the handshake,
				// so the trace covers a scan and the two tools that read it.
				if name == "mcp serve" && !strings.Contains(out.String(), "SCN-502") {
					t.Fatalf("scripted MCP client read no finding: %s", out.String())
				}
				if name == "mcp serve" && (len(command.then) != 2 || !command.complete(out.String()) || !strings.Contains(out.String(), `"id":5,"result"`)) {
					t.Fatalf("scripted MCP client did not complete its three tool calls: %s", out.String())
				}
			})
		}
	}
	// Negative control: closing the client's input without awaiting the last
	// response stops the server before scan_path runs, which must be visible.
	t.Run("mcp serve without await", func(t *testing.T) {
		serve, err := cases("mcp serve")
		if err != nil || len(serve) != 1 {
			t.Fatal(err)
		}
		marker := serve[0].await
		serve[0].await, serve[0].then = "", nil
		out := newCappedBuffer("")
		withStdin(ctx, t, serve[0], out)
		var errOut bytes.Buffer
		cli.Run(ctx, serve[0].args, out, &errOut, cli.Build{Version: "0.0.0-test", Commit: "unknown", Date: "unknown"})
		if strings.Contains(out.String(), marker) {
			t.Fatal("scan_path completed without the awaited input; the await is untested")
		}
	})
	var out, errOut bytes.Buffer
	if code := cli.Run(ctx, []string{"scan", "--help"}, &out, &errOut, cli.Build{Version: "0.0.0-test", Commit: "unknown", Date: "unknown"}); code != 0 {
		t.Fatal(code)
	}
	_, flags, err := parseHelp(out.String())
	if err != nil {
		t.Fatal(err)
	}
	commands, err := cases("scan")
	if err != nil {
		t.Fatal(err)
	}
	var runs [][]string
	for _, command := range commands {
		runs = append(runs, command.args)
	}
	if err := coveredFlags(flags, runs); err != nil {
		t.Fatal(err)
	}
	// Negative control, last because it removes the fixture policy: without the
	// approver-routed policy, guard status no longer reports it and the dry run
	// of guard apply refuses, so each guard case proves the policy was read.
	t.Run("guard commands without the fixture policy", func(t *testing.T) {
		if err := os.Remove(filepath.Join(dir, "home", ".secruna", "policy.yaml")); err != nil {
			t.Fatal(err)
		}
		status, err := cases("guard status")
		if err != nil {
			t.Fatal(err)
		}
		apply, err := cases("guard apply")
		if err != nil {
			t.Fatal(err)
		}
		reads := 0
		for _, command := range append(status, apply...) {
			if !slices.Contains(command.args, "--json") && !slices.Contains(command.args, "--dry-run") {
				continue // a usage refusal or the limits table: no policy is read
			}
			reads++
			var out, errOut bytes.Buffer
			code := cli.Run(ctx, command.args, &out, &errOut, cli.Build{Version: "0.0.0-test", Commit: "unknown", Date: "unknown"})
			if code == command.code && command.complete(out.String()+errOut.String()) {
				t.Errorf("secruna %s passes without the approver-routed policy", strings.Join(command.args, " "))
			}
		}
		if reads != 2 {
			t.Fatalf("%d guard cases read the policy, want 2 (status --json and apply --dry-run)", reads)
		}
	})
}

// A successful trace also needs evidence that the intended Guard command ran.
func TestGuardCaseEvidence(t *testing.T) {
	for _, name := range []string{"guard trust", "guard pause", "guard except", "guard except add", "guard except list", "guard except remove"} {
		t.Run(name, func(t *testing.T) {
			commands, err := cases(name)
			if err != nil || len(commands) != 1 {
				t.Fatalf("cases: %v, %v", commands, err)
			}
			inv := commands[0]
			want := "secruna guard except must be run by a person in an interactive terminal"
			switch name {
			case "guard trust", "guard pause":
				want = "secruna " + name + " must be run by a person in an interactive terminal"
			case "guard except":
				want = "secruna guard except [command]"
			case "guard except list":
				want = "No active exceptions."
			}
			if inv.await != want || !inv.complete(want) {
				t.Errorf("await %q, want %q", inv.await, want)
			}
			for _, output := range []string{"", "unknown flag: --for", "Usage: secruna guard [command]", "some unrelated output"} {
				if inv.complete(output) {
					t.Errorf("accepted unrelated output %q", output)
				}
			}
			wantCode := 2
			if name == "guard except list" {
				wantCode = 0
			}
			if inv.code != wantCode || len(inv.codes) != 0 {
				t.Errorf("exit codes %d/%v, want only %d", inv.code, inv.codes, wantCode)
			}
		})
	}
}

// The scan cases must read a repository that gives a finding, in every output
// format, against a baseline and against a previous result: a trace of scans
// that find nothing does not cover the code that evaluates and reports one.
func TestScanCasesReportAFinding(t *testing.T) {
	t.Parallel()
	commands, err := cases("scan")
	if err != nil {
		t.Fatal(err)
	}
	for flags, want := range map[string]string{
		"":                                    "HIGH · SCN-502",
		"--output table":                      "HIGH      SCN-502",
		"--output md":                         "HIGH · SCN-502",
		"--output json":                       `"rule_id": "SCN-502"`,
		"--output sarif":                      `"ruleId": "SCN-502"`,
		"--baseline baseline.json":            "1 finding is baselined.",
		"--compare result.json":               "HIGH · SCN-502",
		"--compare result.json --fail-on-new": "HIGH · SCN-502",
		"--no-upload":                         "HIGH · SCN-502",
	} {
		args := strings.TrimSpace("scan repo --fail-on none --today 2026-11-26 " + flags)
		at := slices.IndexFunc(commands, func(inv invocation) bool { return strings.Join(inv.args, " ") == args })
		if at < 0 {
			t.Errorf("no case: secruna %s", args)
			continue
		}
		if commands[at].await != want || commands[at].complete("No findings were reported.") {
			t.Errorf("secruna %s awaits %q, want %q", args, commands[at].await, want)
		}
	}
}

// Help names none of these commands, so discovery cannot require their cases.
// config unset follows set and get, so later cases scan with the default.
func TestHiddenCommandCases(t *testing.T) {
	t.Parallel()
	commands, err := cases(otherInvocations)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, inv := range commands {
		if inv.await != "" && !inv.complete("some unrelated output") {
			got = append(got, strings.Join(inv.args, " "))
		}
	}
	want := []string{
		"status", "status --format json",
		"config", "config set control.scan_upload off", "config get control.scan_upload", "config unset control.scan_upload", "config list",
		"guard approve d_abc234",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatal(diff)
	}
}

// withStdin feeds a scripted client to a command that reads os.Stdin through
// the driver's feedStdin, which closes the pipe after the awaited response.
func withStdin(parent context.Context, t *testing.T, command invocation, out *cappedBuffer) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(parent)
	old := os.Stdin
	os.Stdin = r
	t.Cleanup(func() {
		cancel()
		os.Stdin = old
		_ = r.Close()
	})
	go feedStdin(ctx, w, command, out)
}

// TestEgressCI reads the egress job from the parsed workflow, so strings of
// another job can never satisfy it, and requires each check inside one step.
// The recorded-hosts assertion itself is in verifyLog (TestEgressTranscript);
// here the two -verify-log calls that run it are required.
func TestEgressCI(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("../../../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, problem := range egressJobProblems(data) {
		t.Error(problem)
	}
	// Negative controls: checks moved to a job after egress, a nested user
	// namespace, lost private-directory fixture, a tolerated failure and another
	// runner must all be found.
	for _, sabotage := range []string{"moved", "--map-root-user", "private directory", "continue-on-error", "runs-on"} {
		var doc ciWorkflow
		if err := yaml.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		job := doc.Jobs["egress"]
		last := len(job.Steps) - 1
		switch sabotage {
		case "moved":
			doc.Jobs["zz-after-egress"] = job
			job.Steps = job.Steps[:1]
		case "--map-root-user":
			job.Steps[last].Run += "\nsudo unshare --net --map-root-user true\n"
		case "private directory":
			for i := range job.Steps {
				job.Steps[i].Run = strings.ReplaceAll(job.Steps[i].Run, "chmod 0750 .cache/bin", "chmod 0755 .cache/bin")
			}
		case "continue-on-error":
			job.Steps[last].ContinueOnError = true
		default:
			job.RunsOn = "ubuntu-latest"
		}
		doc.Jobs["egress"] = job
		b, err := yaml.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		got := egressJobProblems(b)
		if len(got) == 0 || (sabotage == "moved" && len(got) < len(egressSteps())) {
			t.Errorf("sabotage %q accepted: %v", sabotage, got)
		}
	}
}

type ciWorkflow struct {
	Jobs map[string]ciJob `yaml:"jobs"`
}

type ciJob struct {
	RunsOn string   `yaml:"runs-on"`
	Steps  []ciStep `yaml:"steps"`
}

type ciStep struct {
	Name            string `yaml:"name,omitempty"`
	Run             string `yaml:"run,omitempty"`
	ContinueOnError bool   `yaml:"continue-on-error,omitempty"`
}

// egressSteps lists, per required step, the commands that must share it.
func egressSteps() [][]string {
	return [][]string{
		{"command -v unshare strace ip", "chmod 0750 .cache/bin", "tools/go build -o .cache/bin/repo-checks ./tools/repo-checks", "tools/go build -o .cache/bin/secruna ./cmd/secruna", "tools/go build -tags egressleak -o .cache/bin/secruna-egressleak", "tools/go build -tags hookleak -o .cache/bin/secruna-hookleak ./tools/repo-checks/egress/testdata/hookleak"},
		{"sudo .cache/bin/repo-checks egress -binary .cache/bin/secruna -privacy PRIVACY.md > .cache/egress.log", ".cache/bin/repo-checks egress -privacy PRIVACY.md -verify-log .cache/egress.log"},
		{"sudo unshare --net .cache/bin/repo-checks egress -binary .cache/bin/secruna -privacy PRIVACY.md > .cache/egress-offline.log", ".cache/bin/repo-checks egress -privacy PRIVACY.md -verify-log .cache/egress-offline.log"},
		{"sudo .cache/bin/repo-checks egress -binary .cache/bin/secruna-egressleak", "exit 1", "grep -F 'secruna scan' .cache/leak.log", "grep -F '192.0.2.53' .cache/leak.log"},
		{"sudo .cache/bin/repo-checks egress -binary .cache/bin/secruna-hookleak", "exit 1", "grep -F 'secruna guard hook --client' .cache/hookleak.log", "grep -F '192.0.2.53' .cache/hookleak.log"},
		{"sed '/| `secruna` | `secruna rules show` |/d' PRIVACY.md", "exit 1", "grep -F 'command not documented: rules show' .cache/missing.log"},
		{"sudo .cache/bin/repo-checks egress -inside -binary .cache/bin/secruna -privacy PRIVACY.md", "exit 1", "grep -F 'namespace must contain only active loopback' .cache/host.log"},
	}
}

func egressJobProblems(workflow []byte) []string {
	var doc ciWorkflow
	if err := yaml.Unmarshal(workflow, &doc); err != nil {
		return []string{"workflow unparsed"}
	}
	job, ok := doc.Jobs["egress"]
	if !ok {
		return []string{"CI has no egress job"}
	}
	var problems []string
	if job.RunsOn != "ubuntu-24.04" {
		problems = append(problems, "egress must run on ubuntu-24.04")
	}
	for _, step := range job.Steps {
		if step.ContinueOnError {
			problems = append(problems, "egress step tolerates failure: "+step.Name)
		}
		// The offline wrapper stays in the initial user namespace: the driver
		// creates its own, and a nested one can lose capabilities under the
		// AppArmor user-namespace restriction of ubuntu-24.04.
		if strings.Contains(step.Run, "--map-root-user") {
			problems = append(problems, "CI egress nests a user namespace")
		}
	}
	for _, required := range egressSteps() {
		found := false
		for _, step := range job.Steps {
			all := true
			for _, command := range required {
				all = all && strings.Contains(step.Run, command)
			}
			found = found || all
		}
		if !found {
			problems = append(problems, "CI egress lacks one step with: "+strings.Join(required, " | "))
		}
	}
	return problems
}

// The explain case explains an action in the fixture directory itself, whose
// name the driver ends in a run of digits as here, and prints that directory.
func TestExplainCaseRunsInTheFixtureDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "secruna-egress-3141592653589793")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := fixture(t.Context(), dir); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	t.Setenv("PATH", filepath.Join(dir, "home"))
	t.Setenv("HOME", filepath.Join(dir, "home"))
	t.Setenv("SECRUNA_HOME", filepath.Join(dir, "home", ".secruna"))
	commands, err := cases("guard explain")
	if err != nil || len(commands) != 1 {
		t.Fatalf("%d explain cases, error %v; want 1", len(commands), err)
	}
	if slices.Contains(commands[0].args, "--repo") {
		t.Error("the explain case names a directory other than the fixture's with --repo")
	}
	var out, errOut bytes.Buffer
	args := append(slices.Clone(commands[0].args), "--format", "json")
	if code := cli.Run(t.Context(), args, &out, &errOut, cli.Build{Version: "0.0.0-test", Commit: "unknown", Date: "unknown"}); code != 0 {
		t.Fatalf("exit %d, want 0; stderr: %s", code, errOut.String())
	}
	var doc struct {
		Action struct {
			CWD string `json:"cwd"`
		} `json:"action"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if filepath.Base(doc.Action.CWD) != filepath.Base(dir) {
		t.Errorf("explained directory %q, want %q", doc.Action.CWD, dir)
	}
}
