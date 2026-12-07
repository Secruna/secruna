// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// TestControlDownKeepsLocalDecisions: on an enrolled device, the Auto and Blocked decisions are
// made on the device and never ask Control, so they are the same whether Control answers or is
// unreachable. Negative control: an approver-routed Ask in the same home does ask Control and is
// denied as unreachable while Control is down, so the fake is wired and a hook that asked Control
// for every call would fail this test.
func TestControlDownKeepsLocalDecisions(t *testing.T) {
	policy := hookIOPolicy("enforce",
		`{id: push-needs-lead, when: {kind: shell, class: publish}, then: {ask: {approvers: payments-leads}}, reason: "Push to a protected branch."}`,
		`{id: no-shred, when: {kind: shell, command_exact: "shred -u notes.txt"}, then: blocked, reason: "Agents do not destroy files."}`,
	)
	stdin := func(command string) json.RawMessage {
		raw, err := json.Marshal(map[string]any{
			"session_id": "4f1c2a90-7b3e-4d1a-9c55-2e8f0a6b1d37", "transcript_path": "~", "cwd": "~",
			"permission_mode": "default", "hook_event_name": "PreToolUse", "tool_name": "Bash",
			"tool_input": map[string]string{"command": command}, "tool_use_id": "toolu_01A1",
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, tc := range []struct {
		name, command string
		deny          bool
	}{
		{"auto", "git status", false},
		{"blocked", "shred -u notes.txt", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := newGolden(goldenScript{state: "approved"})
			down := newGolden(goldenScript{down: true})
			withControl, _ := approverRun(t, policy, "claude-code", "PreToolUse", stdin(tc.command), nil, nil, up)
			withoutControl, _ := approverRun(t, policy, "claude-code", "PreToolUse", stdin(tc.command), nil, nil, down)
			if diff := cmp.Diff(withControl, withoutControl); diff != "" {
				t.Errorf("answer changes when Control is down (-up +down):\n%s", diff)
			}
			if up.calls != 0 || down.calls != 0 {
				t.Errorf("Control was asked for a local decision: %d calls up, %d calls down", up.calls, down.calls)
			}
			denied := strings.Contains(withoutControl.Stdout, `"permissionDecision":"deny"`)
			if denied != tc.deny || withoutControl.Code != 0 {
				t.Errorf("answer with Control down: %+v, want deny=%t", withoutControl, tc.deny)
			}
			if tc.deny && !strings.Contains(withoutControl.Stdout, "BLOCKED") {
				t.Errorf("blocked answer does not say BLOCKED: %q", withoutControl.Stdout)
			}
		})
	}
	t.Run("negative control", func(t *testing.T) {
		down := newGolden(goldenScript{down: true})
		got, _ := approverRun(t, policy, "claude-code", "PreToolUse", stdin("git push origin main"), nil, nil, down)
		if down.calls == 0 || !strings.Contains(got.Stdout, "unreachable") {
			t.Errorf("approver-routed Ask with Control down: %d calls, answer %+v", down.calls, got)
		}
	})
}
