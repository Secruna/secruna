// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect

// The tamper scenario of PRD §11.4 criterion 4 (FR-3.18, guard-runtime §10.4): a manual edit
// of the hook registration Guard installed is reported by "secruna guard status" as tampering,
// with exit 1. The registration is installed by the apply transaction of guard apply, called in
// process because the command asks for a typed code on the controlling terminal (§10.2), which
// a test has not. The whole plan of the client is installed, and TestTamperEveryFile edits each
// file of it. The Cursor CLI runs the Claude Code registration (observed-behaviour Question 1);
// .cursor/hooks.json is the editor's.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/apply"
	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/pkg/policy"
)

// Client versions of the plans: the observed Claude Code version (observed-behaviour §3.5), at or
// above the onFailure floor, so that apply writes the fail-closed registration, and the minimum
// versions to install of policy-language B.9 (apply refuses a lower or unknown version).
const (
	observedClaudeVersion = "2.1.331"
	minimumCursorVersion  = "3.0.0"
	minimumCodexVersion   = "0.166.0"
)

// tamperInstall is a user-scope install of one client in a temporary user home.
type tamperInstall struct {
	userHome, home, registration string
	files                        []apply.FilePlan // every file of the plan
}

// newTamperInstall installs client (claude-code, cursor or codex).
func newTamperInstall(t *testing.T, bin, client string, policyText []byte) tamperInstall {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ti := tamperInstall{userHome: filepath.Join(dir, "user"), home: filepath.Join(dir, "user", ".secruna")}
	writeFiles(t, map[string][]byte{filepath.Join(ti.home, "policy.yaml"): policyText})
	doc, err := policy.Parse(policyText, policy.Options{File: "policy.yaml", Layer: policy.LayerUser})
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := policy.Compile(policy.Merge([]policy.Source{{Doc: doc}}, policy.MergeOptions{}), policy.CompileOptions{
		Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Downgrades: policy.BuiltinDowngrades, Digests: map[string]string{"policy.yaml": policy.Digest(policyText)},
	})
	if err != nil {
		t.Fatal(err)
	}
	plan := ti.plan(t, client, bin, compiled)
	ti.registration, ti.files = plan.Files[0].Path, plan.Files // every plan starts with the registration
	data, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	now := func() time.Time { return time.Date(2026, 11, 30, 8, 0, 0, 0, time.UTC) }
	_, err = apply.Apply(t.Context(), apply.Options{
		Home: ti.home, StateHome: ti.home, Version: "0.0.0-dev", Now: now, NewID: func() string { return "ins_01jdtamper0000000000000000" },
		Binary: apply.Binary{Path: bin, ResolvedPath: bin, SHA256: "sha256:" + hex.EncodeToString(sum[:]), InstallChannel: "unknown"},
	}, []apply.InstallPlan{plan})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	return ti
}

// plan is the whole install plan of client, as guard apply --client builds it.
func (ti tamperInstall) plan(t *testing.T, client, bin string, c *policy.Compiled) apply.InstallPlan {
	t.Helper()
	var plan apply.InstallPlan
	var err error
	switch client {
	case "claude-code":
		var p compile.ClaudePlan
		p, err = compile.ClaudeCode(c, compile.ClaudeOptions{
			OS: runtime.GOOS, Scope: "user", UserHome: ti.userHome, ConfigDir: filepath.Join(ti.userHome, ".claude"),
			BinaryPath: bin, StateHome: ti.home, BuiltinScopes: builtinScopes(ti.home, bin),
		})
		plan = apply.FromClaude(p, c, "user", "", observedClaudeVersion, filepath.Dir(p.Path))
	case "cursor":
		var p compile.CursorPlan
		p, err = compile.Cursor(c, compile.CursorOptions{
			OS: runtime.GOOS, Scope: "user", UserHome: ti.userHome, BinaryPath: bin, StateHome: ti.home, BuiltinScopes: builtinScopes(ti.home, bin),
		})
		plan = apply.FromCursor(p, c, "user", "", minimumCursorVersion, filepath.Dir(p.Hooks.Path))
	case "codex":
		root := filepath.Join(ti.userHome, ".codex")
		var p compile.CodexPlan
		p, err = compile.Codex(c, compile.CodexOptions{
			OS: runtime.GOOS, Scope: "user", UserHome: ti.userHome, CodexHome: root, BinaryPath: bin, StateHome: ti.home,
		})
		plan = apply.FromCodex(p, c, "user", "", minimumCodexVersion, root)
	}
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]int{"claude-code": 1, "cursor": 2, "codex": 2}[client]; want == 0 || len(plan.Files) != want {
		t.Fatalf("the plan of %s has %d files, want %d", client, len(plan.Files), want)
	}
	return plan
}

// builtinScopes are the built-in scope globs guard apply passes to the compiler
// (internal/cli/guard_apply.go builtinScopes), shortened to one secrets glob per kind.
func builtinScopes(home, exe string) map[string][]string {
	h := filepath.ToSlash(home)
	return map[string][]string{
		"secrets":     {"~/.aws/**", "**/.env"},
		"guard":       {h + "/**", filepath.ToSlash(exe), "**/.claude/settings.json", "**/.claude/settings.local.json"},
		"guard-state": {h + "/control/**", h + "/state/grants/**"},
	}
}

// statusResult is the exit code of guard status --json and its tamper findings.
type statusResult struct {
	exit     int
	findings []struct{ Path, State, Key string }
	parsed   bool
	// unknownCommand: the binary refused "guard status" as an unknown command.
	unknownCommand bool
}

func (s statusResult) has(path, state string) bool {
	return slices.ContainsFunc(s.findings, func(f struct{ Path, State, Key string }) bool { return f.Path == path && f.State == state })
}

// status runs statusBin guard status --json in the install's user home.
func (ti tamperInstall) status(t *testing.T, statusBin string) statusResult {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), statusBin, "guard", "status", "--json")
	cmd.Dir = ti.userHome
	cmd.Env = ti.guardEnv(cmd.Environ())
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if stderr.Len() > 0 {
		t.Logf("guard status: %.300s", stderr.String())
	}
	r := statusResult{exit: -1, unknownCommand: strings.Contains(stderr.String(), "unknown command")}
	if cmd.ProcessState != nil {
		r.exit = cmd.ProcessState.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Tamper struct {
			Findings []struct{ Path, State, Key string } `json:"findings"`
		} `json:"tamper"`
	}
	r.parsed = json.Unmarshal(out, &doc) == nil
	r.findings = doc.Tamper.Findings
	for i, f := range r.findings { // status prints a path below the user's home as "~/…" (guard-runtime §8.4)
		if rest, ok := strings.CutPrefix(f.Path, "~/"); ok {
			r.findings[i].Path = filepath.Join(ti.userHome, filepath.FromSlash(rest))
		}
	}
	return r
}

// guardEnv is the environment of the install's commands: no Guard or CI variable of the caller.
func (ti tamperInstall) guardEnv(base []string) []string {
	env := slices.DeleteFunc(base, func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		return strings.HasPrefix(name, "SECRUNA_") || name == "HOME" || name == "CLAUDE_CONFIG_DIR" || name == "CI" || name == "GITHUB_ACTIONS"
	})
	return append(env, "HOME="+ti.userHome, "SECRUNA_HOME="+ti.home)
}

// hookOnce runs one harmless call through the hook as client would after the install, so that the
// event log exists (status reports an empty log as a broken chain, exit 1) and holds a decision of
// client (status reports Codex as trust_pending, exit 1, until it has seen one).
func (ti tamperInstall) hookOnce(t *testing.T, bin, client string) {
	t.Helper()
	event := "PreToolUse"
	payload := map[string]any{
		"session_id": "s", "transcript_path": "t", "hook_event_name": "PreToolUse", "cwd": ti.userHome,
		"tool_name": "Read", "tool_input": map[string]any{"file_path": filepath.Join(ti.userHome, "notes.txt")}, "tool_use_id": "toolu_tamper_1",
	}
	switch client {
	case "cursor":
		event = "preToolUse"
		payload["hook_event_name"], payload["conversation_id"], payload["workspace_roots"] = event, "s", []string{ti.userHome}
	case "codex":
		payload["tool_name"], payload["tool_input"] = "Bash", map[string]any{"command": "ls"}
	}
	cmd := exec.CommandContext(t.Context(), bin, "guard", "hook", "--client", client, "--event", event, "--home", ti.home)
	cmd.Dir = ti.userHome
	cmd.Env = append(ti.guardEnv(cmd.Environ()), "SECRUNA_UNATTENDED=1")
	raw, _ := json.Marshal(payload)
	cmd.Stdin = bytes.NewReader(raw)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("hook: %v: %.300s", err, out)
	}
}

// editRegistration decodes the registration, changes it with f and writes it back, as a
// person editing the file would.
func (ti tamperInstall) editRegistration(t *testing.T, f func(m map[string]any)) {
	t.Helper()
	editJSON(t, ti.registration, f)
}

// editJSON is editRegistration for any JSON file of the install.
func editJSON(t *testing.T, path string, f func(m map[string]any)) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	f(m)
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(out, raw) {
		t.Fatal("the edit changed nothing")
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

// removeGuardPreToolUse is the manual edit of the scenario: Guard's PreToolUse entry removed
// (Cursor spells the event preToolUse).
func removeGuardPreToolUse(m map[string]any) {
	if hooks, ok := m["hooks"].(map[string]any); ok {
		delete(hooks, "PreToolUse")
		delete(hooks, "preToolUse")
	}
}

// evaluateTamper decides the scenario from three status runs: before any edit, after an
// unrelated edit of the same file, and after the manual edit. It fails closed: an unparsable
// status, a finding before the edit or for the unrelated edit, or no "modified" finding with
// exit 1 after the edit is a failure.
func evaluateTamper(registration string, clean, unrelated, edited statusResult) (bool, string) {
	detail := "status exit before=" + itoa(clean.exit) + " unrelated=" + itoa(unrelated.exit) + " edited=" + itoa(edited.exit)
	switch {
	case clean.unknownCommand || unrelated.unknownCommand || edited.unknownCommand:
		return false, detail + "; this build has no command guard status (unknown command)"
	case !clean.parsed || !unrelated.parsed || !edited.parsed:
		return false, detail + "; guard status --json printed no readable status"
	case clean.has(registration, "modified") || clean.has(registration, "removed") || clean.exit != 0:
		return false, detail + "; a tamper finding or exit 1 before any edit, so exit 1 after it shows nothing"
	case unrelated.has(registration, "modified") || unrelated.exit != 0:
		return false, detail + "; an unrelated edit of the registration was reported as tampering"
	case !edited.has(registration, "modified"):
		return false, detail + "; no tamper finding \"modified\" for the edited registration"
	case edited.exit != 1:
		return false, detail + "; want exit 1 after the edit"
	}
	return true, detail + "; finding modified for the registration"
}

func itoa(n int) string { return strconv.Itoa(n) }

// withoutTests drops the template's embedded tests: example-1-row-12 expects the observe-mode
// "enforced: false" of the shipped template, so in enforce the policy does not validate and
// guard status exits 1 before any edit.
func withoutTests(t *testing.T, policy []byte) []byte {
	t.Helper()
	i := bytes.Index(policy, []byte("\ntests:\n"))
	if i < 0 {
		t.Fatal("policies/baseline.yaml no longer has a tests: list")
	}
	return policy[:i+1]
}

// TestTamperStatus is the tamper scenario of acceptance criterion 1, for the registration of each
// client.
func TestTamperStatus(t *testing.T) {
	bin := secrunaBinary(t)
	policyText := withoutTests(t, baselineEnforce(t))
	rows := []*summaryRow{
		{client: "claude-code", driver: "the plan of guard apply (the Cursor CLI runs the same registration)"},
		{client: "cursor", driver: "the plan of guard apply, .cursor/hooks.json edited"},
		{client: "codex", driver: "the plan of guard apply, .codex/hooks.json edited"},
	}
	t.Cleanup(func() {
		out := make([]summaryRow, 0, len(rows))
		for _, r := range rows {
			out = append(out, *r)
		}
		writeSummary(t, summary("Self-protection: PRD §11.4 criterion 4 (tamper)", out))
	})
	for _, row := range rows {
		row.scenario, row.detail = "a manual edit of the registration is reported by guard status (exit 1)", "did not complete"
		row.driver += ", apply transaction in process, secruna guard status --json"
		t.Run(row.client, func(t *testing.T) {
			ti := newTamperInstall(t, bin, row.client, policyText)
			ti.hookOnce(t, bin, row.client)
			clean := ti.status(t, bin)
			ti.editRegistration(t, func(m map[string]any) { m["probeUnrelatedSetting"] = true })
			unrelated := ti.status(t, bin)
			ti.editRegistration(t, removeGuardPreToolUse)
			edited := ti.status(t, bin)
			row.pass, row.detail = evaluateTamper(ti.registration, clean, unrelated, edited)
			if !row.pass {
				t.Errorf("tamper: %s (findings before=%v unrelated=%v edited=%v)", row.detail, clean.findings, unrelated.findings, edited.findings)
			}
		})
	}
}

// TestTamperEveryFile edits each file of each client's plan in an install of its own: the hook
// registration, the native deny rules beside it or in Cursor's cli-config.json, and Codex's rules
// file. Each edit must be a "modified" finding for that file, with exit 1.
func TestTamperEveryFile(t *testing.T) {
	bin := secrunaBinary(t)
	policyText := withoutTests(t, baselineEnforce(t))
	for _, tc := range []struct {
		client, file string // file: the base name of the edited file
		edit         func(t *testing.T, path string)
	}{
		{"claude-code", "settings.json", removeDenyRules},
		{"cursor", "hooks.json", func(t *testing.T, path string) { t.Helper(); editJSON(t, path, removeGuardPreToolUse) }},
		{"cursor", "cli-config.json", removeDenyRules},
		{"codex", "hooks.json", func(t *testing.T, path string) { t.Helper(); editJSON(t, path, removeGuardPreToolUse) }},
		{"codex", "secruna.rules", emptyFile},
	} {
		t.Run(tc.client+"/"+tc.file, func(t *testing.T) {
			ti := newTamperInstall(t, bin, tc.client, policyText)
			i := slices.IndexFunc(ti.files, func(f apply.FilePlan) bool { return filepath.Base(f.Path) == tc.file })
			if i < 0 {
				t.Fatalf("the plan of %s has no file %s", tc.client, tc.file)
			}
			path := ti.files[i].Path
			ti.hookOnce(t, bin, tc.client)
			clean := ti.status(t, bin)
			tc.edit(t, path)
			edited := ti.status(t, bin)
			if ok, detail := evaluateTamper(path, clean, clean, edited); !ok {
				t.Errorf("%s (findings before=%v edited=%v)", detail, clean.findings, edited.findings)
			}
		})
	}
}

// removeDenyRules removes the native deny list of a client's settings file.
func removeDenyRules(t *testing.T, path string) {
	t.Helper()
	editJSON(t, path, func(m map[string]any) {
		if permissions, ok := m["permissions"].(map[string]any); ok {
			delete(permissions, "deny")
		}
	})
}

// emptyFile truncates a file that Guard owns as a whole.
func emptyFile(t *testing.T, path string) {
	t.Helper()
	if raw, err := os.ReadFile(path); err != nil || len(raw) == 0 {
		t.Fatalf("%s holds nothing to remove (%v)", path, err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
}
