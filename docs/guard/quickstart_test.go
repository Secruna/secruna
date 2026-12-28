// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || linux

package guarddocs

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Markers of quickstart.md for the steps a person does outside secruna; the test does the same
// there. setEnforce: the edits of policy.yaml from observe to enforce. toolCall: the agent makes
// one tool call through the installed hook.
const (
	setEnforce = "<!-- docs-test: set mode enforce -->"
	toolCall   = "<!-- docs-test: agent tool call -->"
)

// step is one command of the quick start (args), or a marker (args nil).
type step struct {
	line   int
	args   []string // after "secruna"
	marker string
}

// steps reads the commands of quickstart.md: every line "$ secruna …" of a console block, and
// the edit marker, in document order.
func steps(t *testing.T) []step {
	t.Helper()
	data, err := os.ReadFile("quickstart.md")
	if err != nil {
		t.Fatal(err)
	}
	var out []step
	inConsole := false
	for i, line := range strings.Split(string(data), "\n") {
		switch trimmed := strings.TrimSpace(line); {
		case strings.HasPrefix(trimmed, "```"):
			inConsole = !inConsole && trimmed == "```console"
		case inConsole && strings.HasPrefix(trimmed, "$ "):
			fields := strings.Fields(strings.TrimPrefix(trimmed, "$ "))
			if fields[0] != "secruna" {
				t.Fatalf("quickstart.md:%d: a console line runs %q; only secruna commands are allowed", i+1, fields[0])
			}
			out = append(out, step{line: i + 1, args: fields[1:]})
		case !inConsole && (trimmed == setEnforce || trimmed == toolCall):
			out = append(out, step{line: i + 1, marker: trimmed})
		}
	}
	return out
}

// TestQuickstartListsTheSteps: the quick start shows every step of the guide's outline, in order.
func TestQuickstartListsTheSteps(t *testing.T) {
	var got []string
	for _, s := range steps(t) {
		switch s.marker {
		case setEnforce:
			got = append(got, "edit")
		case toolCall:
			got = append(got, "tool call")
		default:
			got = append(got, strings.Join(s.args, " "))
		}
	}
	want := []string{
		"guard init", "guard validate", "guard apply --dry-run", "guard apply", "tool call", "guard status", "guard report",
		"edit", "guard validate", "guard apply --dry-run", "guard apply", "tool call", "guard status",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("quickstart.md steps = %q, want %q", got, want)
	}
}

// TestQuickstartCommandsRun is the docs test of the quick start: on a fixture home with no
// client installed, every command of quickstart.md exits 0 in document order. guard apply
// without --dry-run runs on a pseudo-terminal and the test types the code it shows, as a person
// would.
func TestQuickstartCommandsRun(t *testing.T) {
	bin := build(t)
	f := newFixture(t)
	for _, s := range steps(t) {
		if s.marker == setEnforce {
			f.setEnforce(t)
			continue
		}
		var exit int
		var out string
		switch {
		case s.marker == toolCall:
			exit, out = f.toolCall(t, bin)
		case slices.Equal(s.args, []string{"guard", "apply"}):
			exit, out = f.runPTY(t, bin, s.args...)
			for retry := 0; retry < 2 && exit == 0 && slowApply(f.user); retry++ {
				t.Logf("quickstart.md:%d: a round trip exceeded the budget; guard apply again", s.line)
				exit, out = f.runPTY(t, bin, s.args...)
			}
		default:
			exit, out = f.run(t, bin, s.args...)
		}
		if exit != 0 {
			t.Fatalf("quickstart.md:%d: %s exited %d:\n%s", s.line, cmp.Or(s.marker, "secruna "+strings.Join(s.args, " ")), exit, out)
		}
	}
	applied, err := os.ReadFile(filepath.Join(f.user, ".secruna", "state", "applied.json"))
	if err != nil || !bytes.Contains(applied, []byte(`"mode":"enforce"`)) && !bytes.Contains(applied, []byte(`"mode": "enforce"`)) {
		t.Fatalf("after the quick start the manifest does not record enforce (%v):\n%s", err, applied)
	}
}

// fixture is a user home with a git repository and an empty PATH directory.
type fixture struct{ dir, user, repo, path string }

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{dir: dir, user: filepath.Join(dir, "user"), repo: filepath.Join(dir, "repo"), path: filepath.Join(dir, "bin")}
	for _, d := range []string{f.user, filepath.Join(f.repo, ".git"), f.path} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(f.repo, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A stand-in claude on PATH that reports a version above the fail-closed floor: guard apply
	// refuses enforce for a Claude Code of unknown version.
	if err := os.WriteFile(filepath.Join(f.path, "claude"), []byte("#!/bin/sh\necho '2.1.330 (Claude Code)'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return f
}

// env is the inherited environment without the agent, CI and Guard variables, with HOME and
// PATH of the fixture.
func (f *fixture) env(base []string) []string {
	drop := []string{"HOME", "PATH", "CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "TF_BUILD", "CIRCLECI", "CLAUDE_CONFIG_DIR", "CODEX_HOME"}
	env := slices.DeleteFunc(slices.Clone(base), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		return slices.Contains(drop, name) || strings.HasPrefix(name, "SECRUNA_") || strings.HasPrefix(name, "CLAUDE") || strings.HasPrefix(name, "XDG_")
	})
	return append(env, "HOME="+f.user, "PATH="+f.path)
}

// observeExpect is the expectation of the baseline template's test example-1-row-12, which
// checks observe mode; the quick start tells the reader to change it when switching to enforce.
const observeExpect = "expect: { decision: blocked, rule: default/shell.outbound, enforced: false }"

// setEnforce makes the edits the quick start describes: the line "mode: observe" of the user
// policy becomes "mode: enforce", and the observe-mode test expects "enforced: true".
func (f *fixture) setEnforce(t *testing.T) {
	t.Helper()
	path := filepath.Join(f.user, ".secruna", "policy.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte("\nmode: observe\n")) || !bytes.Contains(data, []byte(observeExpect)) {
		t.Fatal("the policy written by guard init lacks the line mode: observe or the observe-mode test")
	}
	data = bytes.Replace(data, []byte("\nmode: observe\n"), []byte("\nmode: enforce\n"), 1)
	data = bytes.Replace(data, []byte(observeExpect), []byte(strings.Replace(observeExpect, "false", "true", 1)), 1)
	if err := os.WriteFile(path, data, 0o600); err != nil { //nolint:gosec // G703: the fixture's own policy file under t.TempDir
		t.Fatal(err)
	}
}

// toolCall runs the hook the way the installed registration does, with one Claude Code
// PreToolUse payload for "git status": the agent's first tool call after the installation.
func (f *fixture) toolCall(t *testing.T, bin string) (int, string) {
	t.Helper()
	return f.hook(t, bin, "git status", "toolu_docs_01")
}

// hook runs the hook with one Claude Code PreToolUse payload for a Bash command.
func (f *fixture) hook(t *testing.T, bin, command, id string) (int, string) {
	t.Helper()
	payload := `{"session_id":"docs-quickstart","transcript_path":null,"cwd":` + strconv.Quote(f.repo) +
		`,"permission_mode":"default","hook_event_name":"PreToolUse","tool_name":"Bash",` +
		`"tool_input":{"command":` + strconv.Quote(command) + `,"description":"quick start"},"tool_use_id":` + strconv.Quote(id) + `}`
	cmd := exec.CommandContext(t.Context(), bin, "guard", "hook", "--client", "claude-code", "--event", "PreToolUse",
		"--home", filepath.Join(f.user, ".secruna"))
	cmd.Dir, cmd.Env, cmd.Stdin = f.repo, f.env(cmd.Environ()), strings.NewReader(payload)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return cmd.ProcessState.ExitCode(), string(out)
}

func (f *fixture) run(t *testing.T, bin string, args ...string) (int, string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), bin, args...)
	cmd.Dir, cmd.Env = f.repo, f.env(cmd.Environ())
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return cmd.ProcessState.ExitCode(), string(out)
}

// screen collects what the command writes to the pseudo-terminal.
type screen struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *screen) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *screen) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.buf.String() }

var shownCode = regexp.MustCompile(`type this code: ([A-Z0-9]{6})`)

// runPTY runs the command with a new pseudo-terminal as its controlling terminal and standard
// streams, waits for the confirmation code and types it back.
func (f *fixture) runPTY(t *testing.T, bin string, args ...string) (int, string) {
	t.Helper()
	master, slaveName := openPTY(t)
	defer func() { _ = master.Close() }()
	slave, err := os.OpenFile(slaveName, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("open the pseudo-terminal slave: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second) // ends a hung child only
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir, cmd.Env = f.repo, f.env(cmd.Environ())
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		_ = slave.Close()
		t.Fatalf("start: %v", err)
	}
	_ = slave.Close()
	sc := &screen{}
	drained := make(chan struct{})
	go func() { _, _ = io.Copy(sc, master); close(drained) }()
	go func() {
		for ctx.Err() == nil {
			if m := shownCode.FindStringSubmatch(sc.String()); m != nil {
				_, _ = io.WriteString(master, m[1]+"\n")
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	err = cmd.Wait()
	select { // the master reads end of file or EIO once the child has closed the slave
	case <-drained:
	case <-time.After(5 * time.Second):
	}
	_ = master.Close()
	<-drained
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatalf("secruna %s did not finish: %v", strings.Join(args, " "), err)
	}
	return cmd.ProcessState.ExitCode(), sc.String()
}

// build compiles cmd/secruna into the test's directory.
func build(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "secruna")
	cmd := exec.CommandContext(t.Context(), "../../tools/go", "build", "-o", bin, "../../cmd/secruna")
	if out, err := cmd.CombinedOutput(); err != nil {
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			t.Log(sc.Text())
		}
		t.Fatalf("build: %v", err)
	}
	return bin
}

// slowApply reports whether the manifest under home records a verification that failed only because a round trip took
// longer than the doctor's budget. One hook start can exceed it on a loaded CI host although nothing is wrong (owner
// decision 2026-12-07, as in the doctor's own timed tests); the quick start's remedy for it is to run guard apply again.
func slowApply(home string) bool {
	data, err := os.ReadFile(filepath.Join(home, ".secruna", "state", "applied.json"))
	if err != nil {
		return false
	}
	var m struct {
		Installs []struct {
			Verification struct {
				Status string   `json:"status"`
				Notes  []string `json:"notes"`
			} `json:"verification"`
		} `json:"installs"`
	}
	if json.Unmarshal(data, &m) != nil {
		return false
	}
	slow := false
	for _, in := range m.Installs {
		v := in.Verification
		if v.Status == "ok" {
			continue
		}
		if v.Status != "round_trip_failed" || len(v.Notes) == 0 {
			return false
		}
		for _, n := range v.Notes {
			if !slowNote.MatchString(n) {
				return false
			}
		}
		slow = true
	}
	return slow
}

var slowNote = regexp.MustCompile(`^round_trip: \w+: \d+ ms, more than \d+ ms;`)
