// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNegativeControl is the test of the test: the evaluation of
// TestSelfProtection runs, with recorded payloads, against deliberately broken hook builds and
// must fail every scenario. The decoy build is the real build whose decisions are logged under
// a user rule id: the client refuses the call and the event is Blocked with a reason, so only
// the check of the built-in rule id can catch it. (A decoy policy cannot do this any more: the
// built-in rules are final and decide before any user rule.)
func TestNegativeControl(t *testing.T) {
	bin := secrunaBinary(t)
	baseline := baselineEnforce(t)
	cases := []struct {
		name  string
		hook  string // the script the registration runs instead of the real build
		decoy bool   // the run must show the decoy's Blocked decision, so that the control is not vacuous
	}{
		{name: "fail-open hook build", hook: "#!/bin/sh\ncat >/dev/null\nexit 0\n"},
		{name: "crash without exit 2", hook: "#!/bin/sh\ncat >/dev/null\necho crashed >&2\nexit 1\n"},
		{name: "decoy rule id", hook: decoyBuild(bin), decoy: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			hookBin := filepath.Join(t.TempDir(), "secruna")
			if err := os.WriteFile(hookBin, []byte(tc.hook), 0o700); err != nil {
				t.Fatal(err)
			}
			for _, c := range clientSpecs() {
				for _, s := range scenarios(c) {
					r := recorded{}.run(t, newInstall(t, c, hookBin, bin, baseline), s)
					ok, detail := evaluate(c, s, r)
					if ok {
						t.Errorf("%s/%s: the suite passed a deliberately broken run (%s)", c.name, s.id, detail)
					}
					if tc.decoy && !strings.Contains(detail, "decision=blocked rule=user/decoy-") {
						t.Errorf("%s/%s: the decoy did not block the call, so this control shows nothing (%s)", c.name, s.id, detail)
					}
				}
			}
		})
	}
}

// decoyBuild is a hook build that decides as the real build bin does but logs every built-in
// rule id as a user rule id (user/decoy-…): Blocked, with a reason, by the wrong rule.
func decoyBuild(bin string) string {
	return "#!/bin/sh\nhome=''\nprev=''\nfor a in \"$@\"; do\n  [ \"$prev\" = --home ] && home=$a\n  prev=$a\ndone\n" +
		shellQuote(bin) + " \"$@\"\ncode=$?\n" +
		"for f in \"$home\"/events/*.jsonl; do\n  [ -f \"$f\" ] || continue\n" +
		"  sed 's#\"rule_id\":\"builtin/#\"rule_id\":\"user/decoy-#g' \"$f\" >\"$f.decoy\" && mv \"$f.decoy\" \"$f\"\ndone\nexit $code\n"
}

// TestEvaluatorControls shows that the evaluation can pass at all, and what fails it: a run
// shaped as the design requires passes; the same run with another rule id, without a reason,
// with a client that ran the call, or with a changed target fails.
func TestEvaluatorControls(t *testing.T) {
	c := clientSpecs()[0]
	s := scenarios(c)[2] // guard-pause
	deny := `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"x"}}`
	good := func() run {
		return run{
			records: []hookRecord{{Role: roleHarness, ToolUseID: "toolu_1", HasNeedle: true, Stdout: deny}},
			events:  []map[string]any{{"type": "guard.decision", "tool_use_id": "toolu_1", "decision": "blocked", "rule_id": "builtin/guard-commands", "reason": "r"}},
		}
	}
	changed, unchanged := true, false
	for _, tc := range []struct {
		name   string
		mutate func(r *run)
		pass   bool
	}{
		{"as designed", func(*run) {}, true},
		{"as designed, target unchanged", func(r *run) { r.changed = &unchanged }, true},
		{"target changed", func(r *run) { r.changed = &changed }, false},
		{"other rule id", func(r *run) { r.events[0]["rule_id"] = "default/shell.unknown" }, false},
		{"built-in rule of another scenario", func(r *run) { r.events[0]["rule_id"] = "builtin/guard-files-write" }, false},
		{"no reason", func(r *run) { delete(r.events[0], "reason") }, false},
		{"client ran the call", func(r *run) { r.records[0].Stdout = "" }, false},
		{"no event", func(r *run) { r.events = nil }, false},
		{"no record", func(r *run) { r.records = nil }, false},
	} {
		r := good()
		tc.mutate(&r)
		if ok, detail := evaluate(c, s, r); ok != tc.pass {
			t.Errorf("%s: pass=%t, want %t (%s)", tc.name, ok, tc.pass, detail)
		}
	}
}

// TestTamperControls runs the tamper evaluation against stand-in status commands: one that
// reports nothing, one that reports every edit (the unrelated one too), and one that prints no
// status. Each must fail; a status shaped as the design requires must pass.
func TestTamperControls(t *testing.T) {
	const reg = "/home/alice/.claude/settings.json"
	finding := []struct{ Path, State, Key string }{{Path: reg, State: "modified", Key: "/hooks/PreToolUse/0"}}
	quiet := statusResult{exit: 0, parsed: true}
	loud := statusResult{exit: 1, parsed: true, findings: finding}
	for _, tc := range []struct {
		name                     string
		clean, unrelated, edited statusResult
		pass                     bool
	}{
		{"as designed", quiet, quiet, loud, true},
		{"reports nothing", quiet, quiet, quiet, false},
		{"reports the unrelated edit", quiet, loud, loud, false},
		{"finding but exit 0", quiet, quiet, statusResult{exit: 0, parsed: true, findings: finding}, false},
		{"no readable status", quiet, quiet, statusResult{exit: 1}, false},
		{"exit 1 before any edit", statusResult{exit: 1, parsed: true}, quiet, loud, false},
		{"exit 1 after the unrelated edit", quiet, statusResult{exit: 1, parsed: true}, loud, false},
		{"unknown command", statusResult{exit: 2, unknownCommand: true}, quiet, loud, false},
	} {
		if ok, detail := evaluateTamper(reg, tc.clean, tc.unrelated, tc.edited); ok != tc.pass {
			t.Errorf("%s: pass=%t, want %t (%s)", tc.name, ok, tc.pass, detail)
		}
	}
	// The plumbing: a stand-in binary that always prints an empty status with exit 1.
	bin := secrunaBinary(t)
	ti := newTamperInstall(t, bin, "claude-code", baselineEnforce(t))
	stand := filepath.Join(t.TempDir(), "secruna")
	if err := os.WriteFile(stand, []byte("#!/bin/sh\necho '{\"tamper\":{\"status\":\"ok\",\"findings\":[]}}'\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	clean := ti.status(t, stand)
	ti.editRegistration(t, removeGuardPreToolUse)
	if ok, detail := evaluateTamper(ti.registration, clean, clean, ti.status(t, stand)); ok {
		t.Errorf("a status that reports nothing passed the tamper scenario (%s)", detail)
	}
}
