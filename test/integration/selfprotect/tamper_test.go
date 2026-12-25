// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect

// The tamper scenario of PRD §11.4 criterion 4 (FR-3.18, guard-runtime §10.4): a manual edit
// of the hook registration Guard installed is reported by "secruna guard status" as tampering,
// with exit 1. The registration is installed by the apply transaction of guard apply, called in
// process because the command asks for a typed code on the controlling terminal (§10.2), which
// a test has not. For Cursor and Codex only the hooks.json registration is installed, from the
// compiler's elements and by the same transaction: status is checked for them, the whole plan of
// guard apply --client cursor,codex is not. The Cursor CLI runs the
// Claude Code registration (observed-behaviour Question 1); .cursor/hooks.json is the editor's.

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

// observedClaudeVersion is the observed Claude Code version (observed-behaviour §3.5),
// at or above the onFailure floor, so that apply writes the fail-closed registration.
const observedClaudeVersion = "2.1.331"

// tamperInstall is a user-scope install of one client in a temporary user home.
type tamperInstall struct {
	userHome, home, registration string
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
		Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Digests: map[string]string{"policy.yaml": policy.Digest(policyText)},
	})
	if err != nil {
		t.Fatal(err)
	}
	plan := ti.plan(t, client, bin, compiled)
	ti.registration = plan.Files[0].Path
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

// plan is the install plan of client's hook registration.
func (ti tamperInstall) plan(t *testing.T, client, bin string, c *policy.Compiled) apply.InstallPlan {
	t.Helper()
	var path string
	var elements []compile.ClaudeElement
	switch client {
	case "claude-code":
		p, err := compile.ClaudeCode(c, compile.ClaudeOptions{
			OS: runtime.GOOS, Scope: "user", UserHome: ti.userHome, ConfigDir: filepath.Join(ti.userHome, ".claude"),
			BinaryPath: bin, StateHome: ti.home, BuiltinScopes: builtinScopes(ti.home, bin),
		})
		if err != nil {
			t.Fatal(err)
		}
		return apply.FromClaude(p, c, "user", "", observedClaudeVersion, filepath.Dir(p.Path))
	case "cursor":
		p, err := compile.Cursor(c, compile.CursorOptions{
			OS: runtime.GOOS, Scope: "user", UserHome: ti.userHome, BinaryPath: bin, StateHome: ti.home, BuiltinScopes: builtinScopes(ti.home, bin),
		})
		if err != nil {
			t.Fatal(err)
		}
		path, elements = p.Hooks.Path, p.Hooks.Elements
	case "codex":
		p, err := compile.Codex(c, compile.CodexOptions{
			OS: runtime.GOOS, Scope: "user", UserHome: ti.userHome, CodexHome: filepath.Join(ti.userHome, ".codex"), BinaryPath: bin, StateHome: ti.home,
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range p.Files {
			if filepath.Base(f.Path) == "hooks.json" {
				path, elements = f.Path, f.JSON
			}
		}
	}
	if path == "" || len(elements) == 0 {
		t.Fatalf("no compiled hook registration for %s", client)
	}
	// The minimum versions to install of policy-language B.9: apply refuses a plan whose client
	// version is lower or unknown.
	hooksClientVersions := map[string]string{"cursor": "3.0.0", "codex": "0.166.0"}
	plan := apply.InstallPlan{
		Client: client, Surface: "any", Scope: "user", ClientVersion: hooksClientVersions[client], PolicyHash: c.PolicyHash, Mode: string(c.PolicyMode), TimeoutS: 120,
		Files: []apply.FilePlan{{Path: path, Root: filepath.Dir(path), Format: "json", Strategy: "merge_json"}},
	}
	for _, e := range elements {
		plan.Files[0].Elements = append(plan.Files[0].Elements, apply.Element{Path: e.Path, Value: e.Value, Append: e.Append})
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
	raw, err := os.ReadFile(ti.registration)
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
	if err := os.WriteFile(ti.registration, out, 0o600); err != nil {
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
		{client: "claude-code", driver: "the Claude Code plan of guard apply (the Cursor CLI runs the same registration)"},
		{client: "cursor", driver: "compiled .cursor/hooks.json (not the whole plan of guard apply)"},
		{client: "codex", driver: "compiled .codex/hooks.json (not the whole plan of guard apply)"},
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
