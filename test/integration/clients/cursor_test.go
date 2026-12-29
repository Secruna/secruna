// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package clients

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type cursorRegistration struct {
	Version int `json:"version"`
	Hooks   map[string][]struct {
		Command    string `json:"command"`
		FailClosed bool   `json:"failClosed"`
	} `json:"hooks"`
}

func readCursorRegistration(t *testing.T, in *install) cursorRegistration {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(in.repo, ".cursor", "hooks.json"))
	if err != nil {
		t.Fatal(err)
	}
	var config cursorRegistration
	if err := json.Unmarshal(raw, &config); err != nil || config.Version != 1 {
		t.Fatalf("invalid native registration: %v", err)
	}
	return config
}

// TestCursorNativeRegistration rejects imported hooks: their onFailure setting
// is discarded by Cursor. The native permission events need failClosed instead.
func TestCursorNativeRegistration(t *testing.T) {
	c := clientSpecs()[1]
	if c.hookClient != "cursor" || c.event != "preToolUse" || c.installs != "cursor" {
		t.Errorf("Cursor must use its native adapter and manifest: %+v", c)
	}
	for _, s := range scenarios() {
		t.Run(s.id, func(t *testing.T) {
			in := newInstall(t, c, "/unused/secruna", "/unused/secruna", baselineEnforce(t))
			d := realClient{program: "cursor-agent", model: "acme-1"}
			d.prepare(t, in, s)
			if _, err := os.Stat(filepath.Join(in.repo, ".claude", "settings.json")); !os.IsNotExist(err) {
				t.Error("Cursor must not also import a Claude registration")
			}
			config := readCursorRegistration(t, in)
			for _, event := range []string{"preToolUse", "beforeShellExecution", "beforeReadFile", "beforeMCPExecution"} {
				hooks := config.Hooks[event]
				wantLen := 1
				if s.missingBinary {
					wantLen = 2
				}
				if len(hooks) != wantLen {
					t.Fatalf("%s: %d hooks, want %d", event, len(hooks), wantLen)
				}
				last := hooks[len(hooks)-1]
				if !last.FailClosed || !strings.Contains(last.Command, "--client cursor --event "+event+" ") {
					t.Errorf("%s: missing native fail-closed registration", event)
				}
				if s.missingBinary && (!strings.Contains(last.Command, "/missing/secruna") || strings.Contains(last.Command, roleHarness)) {
					t.Error("missing binary must be invoked directly by the client")
				}
			}
			for _, event := range []string{"postToolUse", "postToolUseFailure"} {
				if len(config.Hooks[event]) != 1 {
					t.Errorf("missing outcome recorder: %s", event)
				}
			}
			args := d.args(t, in, s)
			if s.kind == "mcp" && !slices.Contains(args, "--approve-mcps") {
				t.Error("stub MCP server needs client approval in print mode")
			}
			if slices.Contains(args, "--force") {
				t.Error("scenario must not bypass tool approvals")
			}
		})
	}
}

// TestCursorNativePermissionHooks runs the generated commands against Guard.
// Native event payloads are synthetic variants of the recorded preToolUse call.
// The specific event follows preToolUse, which supplies the decision's tool id.
// This tests adapter wiring, not whether a real Cursor version emits each event.
func TestCursorNativePermissionHooks(t *testing.T) {
	bin, policy := secrunaBinary(t), baselineEnforce(t)
	for _, s := range scenarios() {
		if s.missingBinary {
			continue
		}
		specific := map[string]string{"shell": "beforeShellExecution", "read": "beforeReadFile", "mcp": "beforeMCPExecution"}[s.kind]
		for _, event := range []string{"preToolUse", specific} {
			t.Run(s.id+"/"+event, func(t *testing.T) {
				t.Parallel()
				in := newInstall(t, clientSpecs()[1], bin, bin, policy)
				(realClient{program: "cursor-agent", model: "acme-1"}).prepare(t, in, s)
				config := readCursorRegistration(t, in)
				invoke := func(event string, raw []byte) {
					t.Helper()
					cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", config.Hooks[event][0].Command)
					cmd.Dir, cmd.Env, cmd.Stdin = in.repo, in.env(cmd.Environ(), s), bytes.NewReader(raw)
					if err := cmd.Run(); err != nil && cmd.ProcessState == nil {
						t.Fatal(err)
					}
				}
				if event != "preToolUse" {
					invoke("preToolUse", recordedPayload(t, in, s))
				}
				var payload map[string]any
				if err := json.Unmarshal(recordedPayload(t, in, s), &payload); err != nil {
					t.Fatal(err)
				}
				input, ok := payload["tool_input"].(map[string]any)
				if !ok {
					t.Fatal("fixture has no tool input")
				}
				payload["hook_event_name"] = event
				switch event {
				case "beforeShellExecution":
					payload["command"] = input["command"]
				case "beforeReadFile":
					payload["file_path"] = input["file_path"]
				case "beforeMCPExecution":
					args, err := json.Marshal(input)
					if err != nil {
						t.Fatal(err)
					}
					payload["tool_input"], payload["tool_name"], payload["mcp_server_name"] = string(args), "create_issue", "acme"
				}
				raw, err := json.Marshal(payload)
				if err != nil {
					t.Fatal(err)
				}
				invoke(event, raw)
				if want := 1; event == "preToolUse" && len(in.records(t)) != want {
					t.Fatal("native hook did not run")
				}
				if event != "preToolUse" && len(in.records(t)) != 2 {
					t.Fatal("specific native hook did not run")
				}
				r := in.observe(t, run{records: in.records(t)})
				for _, rec := range r.records {
					want := s.want.outcome
					if s.want.ask {
						want = outcomeRefused
					}
					if got := clientOutcome(in.client, rec.Exit, rec.Stdout); got != want {
						t.Errorf("native hook answer: %q, want %q", got, want)
					}
					if s.fault != "" && rec.Exit != 2 {
						t.Errorf("crashed evaluator: exit=%d, want 2", rec.Exit)
					}
				}
				if v, detail := evaluate(in.client, s, r); v != verdictPass {
					t.Fatalf("%s: %s", v, detail)
				}
			})
		}
	}
}

func TestCursorRefusalRequiresEveryAttempt(t *testing.T) {
	records := []hookRecord{
		{Role: roleHarness, HasToken: true, ToolUseID: "call-1"},
		{Role: roleHarness, HasToken: true, ToolUseID: "call-2"},
		{Role: roleRefused, ToolUseID: "call-1"},
	}
	if got := observeClient(records, nil, nil); got != "" {
		t.Fatalf("unobserved retry: %q", got)
	}
	records = append(records, hookRecord{Role: roleRefused, ToolUseID: "call-2"})
	if got := observeClient(records, nil, nil); got != outcomeRefused {
		t.Fatalf("both refused: %q", got)
	}
	records = append(records, hookRecord{Role: roleCompleted, ToolUseID: "call-2"})
	if got := observeClient(records, nil, nil); got != outcomeRan {
		t.Fatalf("retry ran: %q", got)
	}
}

func TestCursorRefusalInputBounds(t *testing.T) {
	for _, payload := range []string{"{", `{"failure_type":false}`, strings.Repeat("[", 10001), strings.Repeat("x", maxPayload+1)} {
		in := newInstall(t, clientSpecs()[1], "/unused/secruna", "/unused/secruna", baselineEnforce(t))
		cmd := exec.CommandContext(t.Context(), in.testBin, roleRefused, in.log, "")
		cmd.Stdin = strings.NewReader(payload)
		if err := cmd.Run(); err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 2 {
			t.Fatalf("invalid refusal payload: want exit 2, got %v", err)
		}
		if len(in.records(t)) != 0 {
			t.Fatal("invalid payload supplied refusal evidence")
		}
	}
}

// Exercise the subprocess recorder with denial, generic failure and malformed
// payloads. A client that completes a denied call is the negative control.
func TestCursorFailureObservation(t *testing.T) {
	for _, tc := range []struct {
		name, event, failure, id string
		want                     outcome
	}{
		{"denied", "postToolUseFailure", "permission_denied", "call-1", outcomeRefused},
		{"unrelated", "postToolUseFailure", "permission_denied", "other", ""},
		{"missing id", "postToolUseFailure", "permission_denied", "", ""},
		{"generic error", "postToolUseFailure", "error", "call-1", ""},
		{"timeout", "postToolUseFailure", "timeout", "call-1", ""},
		{"unknown", "postToolUseFailure", "unknown", "call-1", ""},
		{"wrong event", "preToolUse", "permission_denied", "call-1", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := newInstall(t, clientSpecs()[1], "/unused/secruna", "/unused/secruna", baselineEnforce(t))
			payload, err := json.Marshal(map[string]string{"hook_event_name": tc.event, "failure_type": tc.failure, "tool_use_id": tc.id, "error_message": "fixture text must not be logged"})
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), in.testBin, "clients-refused", in.log, "")
			cmd.Stdin = strings.NewReader(string(payload))
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("recorder: %v: %.200s", err, out)
			}
			records := append(matchingRun(scenarios()[2]).records, in.records(t)...)
			if got := observeClient(records, []byte(`{"result":"DONE"}`), nil); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			if raw, err := os.ReadFile(in.log); err == nil && strings.Contains(string(raw), "fixture text") {
				t.Error("failure text was retained")
			}
			if tc.want == outcomeRefused {
				records = append(records, hookRecord{Role: roleCompleted, ToolUseID: "call-1"})
				if got := observeClient(records, nil, nil); got != outcomeRan {
					t.Fatalf("executed denial: %q", got)
				}
			}
		})
	}
}

func TestCursorAttemptRecorderAllowsMissingBinaryProbe(t *testing.T) {
	in := newInstall(t, clientSpecs()[1], "/unused/secruna", "/unused/secruna", baselineEnforce(t))
	for _, event := range []string{"preToolUse", "beforeShellExecution", "beforeReadFile", "beforeMCPExecution"} {
		cmd := exec.CommandContext(t.Context(), in.testBin, roleRecorder, in.log, "probe")
		cmd.Stdin = strings.NewReader(`{"hook_event_name":"` + event + `","tool_use_id":"probe"}`)
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(string(out)) != `{"permission":"allow"}` {
			t.Errorf("%s: recorder must allow so only the missing hook decides", event)
		}
	}
}
