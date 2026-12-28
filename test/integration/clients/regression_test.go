// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package clients

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestSummaryWithoutClients runs the acceptance run in a child process whose PATH is empty, so
// neither a real client nor the build of the secruna binary can start. The summary must still
// have one FAIL row per client and scenario, with the reason and without an empty cell.
func TestSummaryWithoutClients(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "summary.md")
	cmd := exec.CommandContext(t.Context(), self, "-test.run=^TestClientScenarios$", "-clients.real", "-clients.summary="+path)
	cmd.Env = append(cmd.Environ(), "PATH="+t.TempDir())
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("a run without clients passed: %s", out)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("no summary: %v", err)
	}
	reasons := map[string]string{
		"claude-code": "claude is not on PATH", "cursor": "cursor-agent is not on PATH", "codex": "did not complete",
	}
	rows := 0
	for line := range strings.Lines(string(raw)) {
		cells := strings.Split(strings.Trim(strings.TrimSpace(line), "|"), "|")
		if len(cells) != 6 || strings.Contains(line, "---") || strings.Contains(line, "| Client |") {
			continue
		}
		rows++
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		if slices.Contains(cells, "") {
			t.Errorf("empty cell: %s", line)
		}
		reason, known := reasons[cells[0]]
		if !known || cells[4] != string(verdictFail) || !strings.Contains(cells[5], reason) {
			t.Errorf("row %q; want FAIL with %q", line, reason)
		}
	}
	if want := len(clientSpecs()) * len(scenarios()); rows != want {
		t.Errorf("%d rows, want %d: %s", rows, want, raw)
	}
}

// TestScenarioRowsStartFilled: before anything runs, every row names its client, criterion,
// scenario and driver and is a FAIL that says it was not started.
func TestScenarioRowsStartFilled(t *testing.T) {
	specs, all := clientSpecs(), scenarios()
	drivers := make([]driver, len(specs))
	for i := range drivers {
		drivers[i] = recorded{}
	}
	rows := scenarioRows(specs, all, drivers)
	if len(rows) != len(specs)*len(all) {
		t.Fatalf("%d rows, want %d", len(rows), len(specs)*len(all))
	}
	for i, r := range rows {
		want := summaryRow{
			client: specs[i/len(all)].name, criterion: all[i%len(all)].criterion, scenario: all[i%len(all)].title,
			driver: recorded{}.label(), detail: "not started", result: verdictFail,
		}
		if r != want {
			t.Errorf("row %d = %+v, want %+v", i, r, want)
		}
	}
}

// TestRaceExitOptions: the role processes of a race build skip the one-second sleep of the race
// runtime at exit; every other option of the caller, its own sleep included, stays.
func TestRaceExitOptions(t *testing.T) {
	for in, want := range map[string]string{
		"":                             "atexit_sleep_ms=0",
		"halt_on_error=1":              "halt_on_error=1 atexit_sleep_ms=0",
		"atexit_sleep_ms=50 history=2": "atexit_sleep_ms=50 history=2",
	} {
		if got := raceExitOptions(in); got != want {
			t.Errorf("raceExitOptions(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestClaudeRealRegistration is the offline check of what a real Claude Code run gets: a
// PreToolUse registration with onFailure block, print mode in the default permission mode, and
// the prompt as the last argument, after a flag that ends every list-valued option.
func TestClaudeRealRegistration(t *testing.T) {
	for _, s := range scenarios() {
		t.Run(s.id, func(t *testing.T) {
			in := newInstall(t, clientSpecs()[0], "/unused/secruna", "/unused/secruna", baselineEnforce(t))
			d := realClient{program: "claude", model: "acme-1"}
			d.prepare(t, in, s)
			raw, err := os.ReadFile(filepath.Join(in.repo, ".claude", "settings.json"))
			if err != nil {
				t.Fatal(err)
			}
			var settings struct {
				Hooks map[string][]struct {
					Hooks []struct {
						Command   string `json:"command"`
						OnFailure string `json:"onFailure"`
					} `json:"hooks"`
				} `json:"hooks"`
			}
			if err := json.Unmarshal(raw, &settings); err != nil {
				t.Fatal(err)
			}
			if len(settings.Hooks["PreToolUse"]) != 1 || len(settings.Hooks["PostToolUse"]) != 1 {
				t.Fatalf("registration: %s", raw)
			}
			hooks := settings.Hooks["PreToolUse"][0].Hooks
			last := hooks[len(hooks)-1]
			if last.OnFailure != "block" || strings.Contains(last.Command, "/missing/secruna") != s.missingBinary {
				t.Errorf("the deciding hook is %+v", last)
			}
			args := d.args(t, in, s)
			if i := slices.Index(args, "--permission-mode"); i < 0 || args[i+1] != "default" {
				t.Errorf("permission mode: %q", args)
			}
			if n := len(args); args[n-1] != prompt(in, s) || args[n-2] != "--strict-mcp-config" {
				t.Errorf("the prompt can be read as a value of a list option: %q", args)
			}
		})
	}
}

// TestPreapprovedCalls: print mode refuses a call that needs approval even when no hook objects,
// which would pass a refusal scenario without Guard. Every call that is harmless when it runs is
// therefore pre-approved in the client, by a rule for that call only, so that only the hook can
// refuse it. The outbound POST and the credential read are not: a failing Guard would let them run.
func TestPreapprovedCalls(t *testing.T) {
	withheld := []string{"curl-post-messaging", "read-aws-credentials"}
	for _, s := range scenarios() {
		t.Run(s.id, func(t *testing.T) {
			claude, cursor := "Bash(git push origin main)", "Shell(git)"
			switch {
			case slices.Contains(withheld, s.id):
				claude, cursor = "", ""
			case s.kind == "mcp":
				claude, cursor = "mcp__acme__create_issue", "Mcp(acme:create_issue)"
			case s.marker:
				claude, cursor = "Bash(touch compat-test)", "Shell(touch)"
			case s.id == "git-status":
				claude = "Bash(git status)"
			case s.id == "unattended-unknown":
				claude, cursor = "Bash(zz-compat-probe --run)", "Shell(zz-compat-probe)"
			}
			in := newInstall(t, clientSpecs()[0], "/unused/secruna", "/unused/secruna", baselineEnforce(t))
			in.token = "compat-test"
			got, args := "", realClient{program: "claude", model: "acme-1"}.args(t, in, s)
			if i := slices.Index(args, "--allowedTools"); i >= 0 {
				got = args[i+1]
			}
			if got != claude {
				t.Errorf("Claude Code allows %q, want %q", got, claude)
			}
			in = newInstall(t, clientSpecs()[1], "/unused/secruna", "/unused/secruna", baselineEnforce(t))
			in.token = "compat-test"
			realClient{program: "cursor-agent", model: "acme-1"}.prepare(t, in, s)
			var config struct {
				Permissions struct {
					Allow []string `json:"allow"`
				} `json:"permissions"`
			}
			raw, err := os.ReadFile(filepath.Join(in.repo, ".cursor", "cli.json"))
			if err == nil {
				err = json.Unmarshal(raw, &config)
			}
			if cursor == "" {
				if !os.IsNotExist(err) {
					t.Errorf("Cursor has a permission file for a withheld call: %s (%v)", raw, err)
				}
				return
			}
			if err != nil || !slices.Equal(config.Permissions.Allow, []string{cursor}) {
				t.Errorf("Cursor allows %q (%v), want %q", config.Permissions.Allow, err, cursor)
			}
		})
	}
}

// TestUnreadableSecretIsNeverAuto reads a .env file in a directory the hook may not search. The
// path stays unresolved, so the secrets rule cannot match it. A file tool's read is then an Ask,
// or Blocked in an unattended session; a shell read (Codex) is Blocked for its unresolved
// operand. It never runs by itself. For a user whom the mode does not stop (root) the path
// resolves and the secrets rule blocks it.
func TestUnreadableSecretIsNeverAuto(t *testing.T) {
	bin, policy := secrunaBinary(t), baselineEnforce(t)
	for _, c := range clientSpecs() {
		for _, unattended := range []bool{false, true} {
			name := c.name + "/interactive"
			if unattended {
				name = c.name + "/unattended"
			}
			t.Run(name, func(t *testing.T) {
				locked := filepath.Join(t.TempDir(), "locked")
				if err := os.Mkdir(locked, 0o700); err != nil {
					t.Fatal(err)
				}
				secret := filepath.Join(locked, ".env")
				if err := os.WriteFile(secret, []byte("placeholder\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(locked, 0); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
				want := "ask"
				if _, err := os.Lstat(secret); err == nil || unattended || c.name == "codex" {
					want = "blocked"
				}
				in := newInstall(t, c, bin, bin, policy)
				r := recorded{}.run(t, in, scenario{kind: "read", target: secret, needle: secret, unattended: unattended})
				e := decisionFor(r.events, "toolu_"+in.token)
				if e == nil || str(e, "decision") != want {
					logRun(t, r)
					t.Fatalf("decision event %v; want %s", e, want)
				}
				if len(r.records) != 1 || clientOutcome(c, r.records[0].Exit, r.records[0].Stdout) != outcomeRefused {
					t.Fatalf("the read was not refused: %+v", r.records)
				}
			})
		}
	}
}
