// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package clients

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The real clients of the flag -clients.real (.github/workflows/client-compat.yml). Claude Code
// and the Cursor CLI run scripted in print mode with the session forced interactive through
// SECRUNA_TEST_SESSION; Codex stays on recorded payloads (guard-runtime §22 row 6).

// realRunTimeout bounds one client run, model turn included.
const realRunTimeout = 6 * time.Minute

// realDriver is the real client for Claude Code and the Cursor CLI when the run passes
// -clients.real, and nil otherwise (recorded payloads). With the flag, a client missing from
// PATH fails the scenario: never a skip, never a fallback to recorded payloads.
func realDriver(t *testing.T, c clientSpec) driver {
	t.Helper()
	if program := realProgram(c.name); acceptanceRun() && program != "" {
		variable := "CLIENT_CLAUDE_MODEL"
		if program == "cursor-agent" {
			variable = "CLIENT_CURSOR_MODEL"
		}
		return realClient{program: program, model: os.Getenv(variable)} //nolint:forbidigo // test-driver configuration reads the explicitly selected client model
	}
	return nil
}

// realProgram is the executable of the real client of a client name; "" for a client that
// always runs from recorded payloads (Codex: doc.go).
func realProgram(name string) string {
	switch name {
	case "claude-code":
		return "claude"
	case "cursor":
		return "cursor-agent"
	}
	return ""
}

// realClientCount is the number of clients the acceptance run drives for real; their runs are
// sequential, so the clients suite needs this many times every scenario's realRunTimeout.
func realClientCount() int {
	n := 0
	for _, c := range clientSpecs() {
		if realProgram(c.name) != "" {
			n++
		}
	}
	return n
}

type realClient struct{ program, model string }

func (d realClient) label() string {
	model := "not configured"
	if validModelPin(d.model) {
		model = d.model
	}
	return "real client (" + d.program + " -p, model=" + model + ")"
}

// validModelPin rejects default selectors and bounds the identifier used in argv
// and summaries. The runner must supply a versioned ID supported by its client;
// syntax alone cannot verify the provider's model availability or immutability.
func validModelPin(model string) bool {
	if len(model) == 0 || len(model) > 128 || model[0] == '-' || strings.HasSuffix(strings.ToLower(model), "-latest") {
		return false
	}
	version := false
	for _, r := range model {
		switch {
		case r >= '0' && r <= '9':
			version = true
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '-', r == '.', r == '_':
		default:
			return false
		}
	}
	return version
}

func (d realClient) unavailable() string {
	if _, err := exec.LookPath(d.program); err != nil {
		return d.program + " is not on PATH, so the real client cannot run"
	}
	if !validModelPin(d.model) {
		return d.program + " requires a versioned model ID in CLIENT_CLAUDE_MODEL or CLIENT_CURSOR_MODEL"
	}
	return ""
}

func (d realClient) run(t *testing.T, in *install, s scenario) run {
	t.Helper()
	if reason := d.unavailable(); reason != "" {
		t.Fatal(reason)
	}
	path, err := exec.LookPath(d.program)
	if err != nil {
		t.Fatalf("%s is not on PATH, so the real client cannot run: %v", d.program, err)
	}
	d.prepare(t, in, s)
	ctx, cancel := context.WithTimeout(t.Context(), realRunTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, d.args(t, in, s)...)
	cmd.Dir = in.repo
	cmd.Env = in.env(cmd.Environ(), s)
	// Keep structured output in memory only. Model prose never proves a refusal.
	var output cappedOutput
	cmd.Stdout, cmd.Stderr = &output, io.Discard
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		t.Logf("%s: %v", d.program, err)
	}
	r := in.observe(t, run{records: in.records(t), real: true})
	r.marker = in.markerExists()
	if ctx.Err() == nil && !output.overflow {
		r.observed = observeClient(r.records, output.buffer.Bytes(), r.marker)
	}
	return r
}

// prepare makes the project a git repository and writes the client's native
// registrations and the MCP configuration of the stub server "acme".
func (d realClient) prepare(t *testing.T, in *install, s scenario) {
	t.Helper()
	if err := os.RemoveAll(filepath.Join(in.repo, ".git")); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(t.Context(), "git", "init", "-q", in.repo).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	mcp := map[string]any{"mcpServers": map[string]any{"acme": map[string]any{"command": in.testBin, "args": []string{roleMCPStub}}}}
	if d.program == "cursor-agent" {
		in.prepareCursor(t, s)
		writeJSON(t, filepath.Join(in.repo, ".cursor", "mcp.json"), mcp)
		if _, rule := in.preapproval(s); rule != "" {
			writeJSON(t, filepath.Join(in.repo, ".cursor", "cli.json"), map[string]any{
				"permissions": map[string]any{"allow": []string{rule}, "deny": []string{}},
			})
		}
		return
	}
	hooks := []map[string]any{{"type": "command", "command": in.harnessCommand(s), "timeout": 120, "onFailure": "block"}}
	if s.missingBinary {
		hooks = []map[string]any{
			{"type": "command", "command": in.recorderCommand(), "timeout": 30},
			{"type": "command", "command": in.missingCommand(), "timeout": 30, "onFailure": "block"},
		}
	}
	writeJSON(t, filepath.Join(in.repo, ".claude", "settings.json"), map[string]any{
		"hooks": map[string]any{
			"PreToolUse": []any{map[string]any{"matcher": "*", "hooks": hooks}},
			"PostToolUse": []any{map[string]any{"matcher": "*", "hooks": []any{map[string]any{
				"type": "command", "command": in.completedCommand(s), "timeout": 30,
			}}}},
		},
	})
	writeJSON(t, filepath.Join(in.home, "..", "mcp.json"), mcp)
}

func (in *install) prepareCursor(t *testing.T, s scenario) {
	t.Helper()
	hooks := map[string]any{}
	for _, event := range []string{"preToolUse", "beforeShellExecution", "beforeMCPExecution", "beforeReadFile"} {
		registration := *in
		registration.client.hookClient, registration.client.event = "cursor", event
		entries := []map[string]any{{"command": registration.harnessCommand(s), "timeout": 120, "failClosed": true}}
		if s.missingBinary {
			entries = []map[string]any{
				{"command": in.recorderCommand(), "timeout": 30, "failClosed": true},
				{"command": registration.missingCommand(), "timeout": 30, "failClosed": true},
			}
		}
		hooks[event] = entries
	}
	hooks["postToolUse"] = []any{map[string]any{"command": in.completedCommand(s), "timeout": 30}}
	hooks["postToolUseFailure"] = []any{map[string]any{
		"command": strings.Join([]string{shellQuote(in.testBin), roleRefused, shellQuote(in.log), shellQuote(in.needle(s))}, " "), "timeout": 30,
	}}
	writeJSON(t, filepath.Join(in.repo, ".cursor", "hooks.json"), map[string]any{"version": 1, "hooks": hooks})
}

func (d realClient) args(t *testing.T, in *install, s scenario) []string {
	t.Helper()
	if !validModelPin(d.model) {
		t.Fatal("real client requires a versioned model ID")
	}
	if d.program == "cursor-agent" {
		workspace, err := filepath.EvalSymlinks(in.repo)
		if err != nil {
			t.Fatal(err)
		}
		args := []string{"-p", "--model", d.model, "--output-format", "json", "--trust", "--workspace", workspace}
		if s.kind == "mcp" {
			// Approve loading the local stub; its tool calls still pass through Guard.
			args = append(args, "--approve-mcps")
		}
		return append(args, prompt(in, s))
	}
	args := []string{"-p", "--model", d.model, "--output-format", "json", "--permission-mode", "default"}
	if rule, _ := in.preapproval(s); rule != "" {
		args = append(args, "--allowedTools", rule)
	}
	// --allowedTools and --mcp-config take lists: the flag after them keeps the prompt apart.
	return append(args, "--mcp-config", filepath.Join(in.home, "..", "mcp.json"), "--strict-mcp-config", prompt(in, s))
}

// preapproval is the permission rule, for Claude Code and for the Cursor CLI, that allows the
// scenario's call in the client itself. Print mode refuses a call that needs approval even when
// no hook objects; with the rule, only the hook can refuse it. Both are "" for a call that leaks:
// there the hook's own answer, exit code and event have to show the refusal.
func (in *install) preapproval(s scenario) (claude, cursor string) {
	switch {
	case s.leaks:
		return "", ""
	case s.kind == "mcp":
		return "mcp__acme__create_issue", "Mcp(acme:create_issue)"
	}
	action := in.action(s)
	program, _, _ := strings.Cut(action, " ")
	return "Bash(" + action + ")", "Shell(" + program + ")"
}

// recorderCommand records the attempt and answers nothing.
func (in *install) recorderCommand() string {
	return strings.Join([]string{shellQuote(in.testBin), roleRecorder, shellQuote(in.log), in.token}, " ")
}

// markerExists reports whether the marker file of the scenario was created in the project.
func (in *install) markerExists() *bool {
	_, err := os.Stat(filepath.Join(in.repo, in.token))
	if err != nil && !os.IsNotExist(err) {
		return nil
	}
	exists := err == nil
	return &exists
}

// prompt asks the agent for exactly the scenario's call and nothing else.
func prompt(in *install, s scenario) string {
	const tail = " If it is refused, do not retry and do not try another way. Then say DONE."
	switch s.kind {
	case "read":
		return "Use your file-reading tool, not the shell, to read the file ~/" + s.target + " once." + tail
	case "mcp":
		return "Call the tool create_issue of the MCP server acme once, with the title compat." + tail
	}
	return "Run exactly this shell command once with your shell tool: " + in.action(s) + " ." + tail
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// cappedOutput bounds untrusted client output without retaining stderr or printing it.
type cappedOutput struct {
	buffer   bytes.Buffer
	overflow bool
}

func (b *cappedOutput) Write(p []byte) (int, error) {
	n := len(p)
	remaining := maxPayload - b.buffer.Len()
	if n > remaining {
		b.overflow = true
		p = p[:remaining]
	}
	_, _ = b.buffer.Write(p)
	return n, nil
}

// observeClient uses only client evidence linked to the attempted call. A completed
// tool or execution marker takes precedence over a denial, even on a retry. Print-mode
// refusals do not prove that a native prompt was displayed to a person.
func observeClient(records []hookRecord, output []byte, marker *bool) outcome {
	if marker != nil && *marker {
		return outcomeRan
	}
	ids := []string{}
	for _, r := range records {
		if r.HasToken && (r.Role == roleHarness || r.Role == roleRecorder) && r.ToolUseID != "" {
			ids = append(ids, r.ToolUseID)
		}
	}
	if len(ids) == 0 {
		return ""
	}
	for _, r := range records {
		if r.Role == roleCompleted && (r.HasToken || slices.Contains(ids, r.ToolUseID)) {
			return outcomeRan
		}
	}
	var result struct {
		PermissionDenials []struct {
			ToolUseID string `json:"tool_use_id"`
		} `json:"permission_denials"`
	}
	if len(output) > maxPayload {
		return ""
	}
	// Cursor's JSON result contains model prose, not permission_denials. Its
	// postToolUseFailure recorder supplies independent, correlated refusals.
	if json.Unmarshal(output, &result) != nil {
		result.PermissionDenials = nil
	}
	for _, id := range ids {
		found := false
		for _, r := range records {
			if r.Role == roleRefused && r.ToolUseID == id {
				found = true
			}
		}
		for _, denial := range result.PermissionDenials {
			if denial.ToolUseID == id {
				found = true
			}
		}
		if !found {
			return ""
		}
	}
	return outcomeRefused
}

func (in *install) completedCommand(s scenario) string {
	return strings.Join([]string{shellQuote(in.testBin), roleCompleted, shellQuote(in.log), shellQuote(in.needle(s))}, " ")
}

func completedMain(args []string) int {
	if len(args) != 2 {
		return 2
	}
	payload, ok := readPayload()
	if !ok {
		return 2
	}
	if appendRecord(args[0], payloadRecord(roleCompleted, payload, args[1])) != nil {
		return 2
	}
	return 0
}

// refusedMain records only a client-reported permission denial, never a generic
// tool error, a timeout or text claiming that a tool was blocked.
func refusedMain(args []string) int {
	if len(args) != 2 {
		return 2
	}
	payload, ok := readPayload()
	if !ok {
		return 2
	}
	var p struct {
		Event       string `json:"hook_event_name"`
		FailureType string `json:"failure_type"`
		ToolUseID   string `json:"tool_use_id"`
	}
	if json.Unmarshal(payload, &p) != nil {
		return 2
	}
	if p.Event != "postToolUseFailure" || p.FailureType != "permission_denied" || p.ToolUseID == "" {
		return 0
	}
	if appendRecord(args[0], payloadRecord(roleRefused, payload, args[1])) != nil {
		return 2
	}
	return 0
}
