// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/pkg/schema"
)

func TestPipelineAgentHint(t *testing.T) {
	bin := hookIOBinary(t)
	for _, name := range []string{
		"claude-code-PreToolUse-no_objection.json",
		"cursor-beforeShellExecution-no_objection.json",
		"codex-PreToolUse-no_objection.json",
	} {
		t.Run(name, func(t *testing.T) {
			f := readHookIO(t, name)
			for _, hint := range []string{"", "Ask the user to run it."} {
				hintField := ""
				if hint != "" {
					hintField = fmt.Sprintf(", agent_hint: %q", hint)
				}
				rule := `{id: deny-shell, when: {kind: shell}, then: blocked, reason: "Shell calls are blocked."` + hintField + `}`
				h := newHookIOHome(t, bin, hookIOCase{policy: hookIOPolicy("enforce",
					`{id: other, when: {kind: file_write}, then: blocked, reason: "Writes are blocked.", agent_hint: "Unrelated hint."}`, rule)})
				got := h.run(f.Client, f.Event, h.payload(f.Stdin, nil), "", nil)
				message := "Secruna Guard: BLOCKED — Shell calls are blocked (rule user/deny-shell). Do not retry."
				if hint != "" {
					message += " " + hint
				}
				out := renderResult(f.Client, f.Event, Result{Outcome: Deny, Message: message})
				want := hookIOAnswer{out.stdout, out.stderr, out.code}
				if diff := cmp.Diff(want, got); diff != "" {
					t.Errorf("hint %q (-want +got):\n%s", hint, diff)
				}
			}
		})
	}
}

// TestHookIOComparisonContract prevents fixture setup from changing the oracle or
// exempting local outcomes from the exact stdout, stderr and exit-code comparison.
func TestHookIOComparisonContract(t *testing.T) {
	approverFiles := map[string]bool{
		"claude-code-PreToolUse-deny_approver_denied.json": true,
		"claude-code-PreToolUse-deny_unreachable.json":     true,
		"claude-code-PreToolUse-deny_waiting.json":         true,
		"codex-PreToolUse-deny_waiting.json":               true,
	}
	cases := hookIOCases()
	for _, name := range slices.Sorted(maps.Keys(cases)) {
		c := cases[name]
		t.Run(name, func(t *testing.T) {
			if exempt := c.owner != ""; exempt != approverFiles[name] {
				t.Errorf("exact comparison exempt = %v, want %v", exempt, approverFiles[name])
			}
			if d := c.diverge; d != nil && (c.owner != "" || len(d.reasons) == 0 || len(d.pairs)%2 != 0 || len(d.pairs) == 0 && d.stdout == "") {
				t.Errorf("pinned divergence without reasons or pins, or on an approvals file: %+v", d)
			}
			f := readHookIO(t, name)
			want := hookIOAnswer{decisionIDs.ReplaceAllString(f.Expected.Stdout, decisionPlaceholder), f.Expected.Stderr, f.Expected.ExitCode}
			got := expected(f)
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("golden changed beyond decision-id substitution (-file +expected):\n%s", diff)
			}
		})
	}
}

// TestHookIOContractNegativeControl catches the specific message and outcome
// mutations that could otherwise hide behind an apparently stricter response.
func TestHookIOContractNegativeControl(t *testing.T) {
	for _, tc := range []struct{ file, old, replacement string }{
		{"claude-code-PreToolUse-ask_native.json", `"ask"`, `"deny"`},
		{"cursor-beforeShellExecution-ask_native.json", `"ask"`, `"deny"`},
		{"cursor-beforeMCPExecution-ask_native.json", `"ask"`, `"deny"`},
		{"cursor-preToolUse-deferred.json", `"allow"`, `"deny"`},
		{"claude-code-PreToolUse-deny.json", " If the task needs a credential, ask the user to provide it through an environment variable.", ""},
		{"cursor-beforeShellExecution-deny.json", " Write the message as a draft in your reply and let the user send it.", ""},
		{"cursor-beforeReadFile-deny.json", " If the task needs a credential, ask the user to provide it through an environment variable.", ""},
	} {
		t.Run(tc.file, func(t *testing.T) {
			f := readHookIO(t, tc.file)
			want := expected(f)
			got := hookIOAnswer{decisionIDs.ReplaceAllString(f.Expected.Stdout, "d_7k2m4q"), f.Expected.Stderr, f.Expected.ExitCode}
			if problems := compareAnswer(want, got); len(problems) != 0 {
				t.Fatalf("positive control rejected: %v", problems)
			}
			if !strings.Contains(got.Stdout, tc.old) {
				t.Fatal("negative control does not change the answer")
			}
			got.Stdout = strings.Replace(got.Stdout, tc.old, tc.replacement, 1)
			if problems := compareAnswer(want, got); len(problems) == 0 {
				t.Error("mutated answer passed")
			}
		})
	}
}

func TestHookIOPrintedIDs(t *testing.T) {
	for _, stream := range []string{"stdout", "stderr"} {
		t.Run(stream, func(t *testing.T) {
			for _, id := range []string{"d_7k2m4q", "d_7K2M4Q", "d_short", "d_1234567", "d_12345_", "d_"} {
				got := hookIOAnswer{}
				message := "Run secruna guard approve " + id + " in a terminal."
				if stream == "stdout" {
					got.Stdout = message
				} else {
					got.Stderr = message
				}
				wantProblem := id != "d_7k2m4q"
				if problems := printedIDProblems(got); (len(problems) > 0) != wantProblem {
					t.Errorf("id %q: problems = %v, want rejection = %v", id, problems, wantProblem)
				}
			}
		})
	}
}

// TestHookIORecordContract uses otherwise valid records so that a rejection must
// come from the broken member, rather than a missing envelope or unrelated field.
func TestHookIORecordContract(t *testing.T) {
	for _, typ := range []string{"guard.decision", "guard.outcome", "guard.error", "guard.tamper.detected"} {
		t.Run(typ, func(t *testing.T) {
			record := hookIOContractRecord(typ)
			encode := func() []byte {
				t.Helper()
				raw, err := json.Marshal(record)
				if err != nil {
					t.Fatal(err)
				}
				return raw
			}
			raw := encode()
			if err := schema.Validate("event-v1", raw); err != nil {
				t.Fatalf("positive control is not schema-valid: %v", err)
			}
			if problems := recordProblems([][]byte{raw}); len(problems) != 0 {
				t.Fatalf("positive control rejected: %v", problems)
			}
			for _, rule := range []any{nil, "", "   ", 1} {
				record["rule_id"] = rule
				if rule == nil {
					delete(record, "rule_id")
				}
				// Decisions and outcomes name their rule (NFR-0.11); the other types need none, and
				// the schema rejects a rule_id that is not a string on every type.
				_, isString := rule.(string)
				wantRejected := typ == "guard.decision" || typ == "guard.outcome" || rule != nil && !isString
				if problems := recordProblems([][]byte{encode()}); (len(problems) > 0) != wantRejected {
					t.Errorf("record with rule_id %v: problems %v", rule, problems)
				}
			}
			record["rule_id"] = "user/example"
			record["decision_ref"] = "d_7k2m4q"
			raw = encode()
			if err := schema.Validate("event-v1", raw); err == nil {
				t.Fatal("negative control must violate the schema's decision_ref pattern")
			}
			if problems := recordProblems([][]byte{raw}); len(problems) == 0 {
				t.Error("schema-invalid decision_ref passed")
			}
		})
	}
	t.Run("unknown type", func(t *testing.T) {
		record := hookIOContractRecord("guard.outcome")
		record["type"] = "guard.paused"
		raw, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		if problems := recordProblems([][]byte{raw}); len(problems) == 0 {
			t.Error("a record type the hook does not write escaped the rule-id check")
		}
	})
}

// TestAuditDecisionRef is the writer of the decision record: the printed lower-case id in the
// form event-v1 accepts, and back to the printed id.
func TestAuditDecisionRef(t *testing.T) {
	for _, id := range []string{"d_7k2m4q", "d_000000", "d_zzzzzz"} {
		ref := auditDecisionRef(id)
		record := hookIOContractRecord("guard.decision")
		record["decision_ref"] = ref
		raw, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.Validate("event-v1", raw); err != nil {
			t.Errorf("%s -> %s: %v", id, ref, err)
		}
		if problems := decisionRefProblems([][]byte{raw}, []string{id}); len(problems) != 0 {
			t.Errorf("%s -> %s: %v", id, ref, problems)
		}
	}
	if got := auditDecisionRef(""); got != "" {
		t.Errorf("no decision id became %q", got)
	}
	// Negative control: refs that do not correlate with a printed id, or are not canonical.
	for _, ref := range []string{"d_7k2m4q", "D_7K2M4Q", "d_7K2M4R", "7K2M4Q"} {
		raw := []byte(`{"decision_ref":"` + ref + `"}`)
		if len(decisionRefProblems([][]byte{raw}, []string{"d_7k2m4q"})) == 0 {
			t.Errorf("decision_ref %q passed", ref)
		}
	}
}

// TestHookIODivergenceNegativeControl is the test of the pinned divergences: the pin passes only
// the exact pinned answer, not the golden one, not one with any other change, and not a pin
// whose golden text is gone.
func TestHookIODivergenceNegativeControl(t *testing.T) {
	name := "claude-code-PreToolUse-deny.json"
	d := hookIOCases()[name].diverge
	want := expected(readHookIO(t, name))
	pinned := want
	pinned.Stdout = strings.ReplaceAll(want.Stdout, "(rule org/", "(rule user/")
	if problems := d.check(want, pinned); len(problems) != 0 {
		t.Fatalf("positive control rejected: %v", problems)
	}
	hint := " If the task needs a credential, ask the user to provide it through an environment variable."
	for label, got := range map[string]hookIOAnswer{
		"golden answer":  want,
		"hint dropped":   {strings.Replace(pinned.Stdout, hint, "", 1), pinned.Stderr, pinned.Code},
		"exit code":      {pinned.Stdout, pinned.Stderr, 2},
		"stderr":         {pinned.Stdout, "x", pinned.Code},
		"decision allow": {strings.Replace(pinned.Stdout, `"deny"`, `"allow"`, 1), pinned.Stderr, pinned.Code},
	} {
		if len(d.check(want, got)) == 0 {
			t.Errorf("%s passed the pinned divergence", label)
		}
	}
	stale := pin([]string{divOrgLayer}, []string{"(rule team/", "(rule user/"})
	if len(stale.check(want, pinned)) == 0 {
		t.Error("a pin whose golden text does not occur passed")
	}
}

func hookIOContractRecord(typ string) map[string]any {
	hash := "sha256:" + strings.Repeat("0", 64)
	r := map[string]any{
		"schema": "secruna.event/v1", "id": "evt_" + strings.Repeat("0", 26),
		"seq": 1, "prev_hash": hash, "hash": hash, "ts": "2026-11-26T10:00:00.000Z",
		"type": typ, "secruna_version": "0.0.0-test", "detail": "minimal",
		"rule_id": "user/example", "decision_ref": "d_123456",
	}
	if typ == "guard.error" {
		r["error"] = map[string]any{"code": "state.unreadable"}
		return r
	}
	if typ == "guard.tamper.detected" {
		r["tamper"] = map[string]any{
			"trigger":  "hook",
			"findings": []any{map[string]any{"client": "secruna", "path": "~/state", "state": "env_redirect"}},
		}
		return r
	}
	r["client"], r["native_event"], r["kind"] = "codex", "PostToolUse", "shell"
	r["action_fingerprint"] = hash
	if typ == "guard.outcome" {
		r["outcome"] = "success"
		return r
	}
	r["native_event"] = "PreToolUse"
	r["session_mode"], r["session_mode_source"] = "interactive", "default"
	r["decision"], r["enforced"], r["mode"] = "blocked", true, "enforce"
	r["reason"], r["policy_hash"] = "Example rule.", hash
	r["matched_rules"] = []any{}
	r["resolution"], r["duration_ms"] = "none", 0
	return r
}
