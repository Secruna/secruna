// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/schema"

	"github.com/google/go-cmp/cmp"
)

// The approver rules of the golden run: one per kind of action in the hook-io payloads.
func approverPolicy(options string) string {
	then := "{ask: {approvers: payments-leads" + options + "}}"
	return hookIOPolicy("enforce",
		`{id: push-to-main-needs-lead, when: {kind: shell, class: publish}, then: `+then+`, reason: "Push to a protected branch."}`,
		`{id: mcp-needs-lead, when: {kind: mcp_call}, then: `+then+`, reason: "Calls to this tool need a lead."}`,
		`{id: ci-needs-lead, when: {kind: file_write, path_glob: ["**/.github/workflows/**"], path_not_in: guard}, then: `+then+`, reason: "Writing CI definitions needs a lead."}`,
	)
}

// goldenControl is a scripted approvals client for the golden run, faked at the hook's own port
// (ApprovalFunc): the hook package reaches no network package, not even in its tests (rule R4).
// The client itself runs against a fake Control in internal/controlclient/approvals_test.go.
// The clock moves as the client's would: by hold_s while the request waits, by the 5 s total
// timeout of an attempt while Control is down.
type goldenControl struct {
	goldenScript
	mu    sync.Mutex
	now   time.Time
	calls int
}

// goldenScript is what the scripted Control answers.
type goldenScript struct {
	down    bool
	state   string // the state every wait answers
	comment string
	until   time.Time        // the end of the suspension when state is "emergency"
	after   time.Duration    // how long the approver takes to decide
	changed *schema.Approval // the approved request that was replaced because its bindings changed
}

func newGolden(s goldenScript) *goldenControl {
	return &goldenControl{goldenScript: s, now: goldenStart()}
}

func (g *goldenControl) clock() time.Time { g.mu.Lock(); defer g.mu.Unlock(); return g.now }

func (g *goldenControl) resolve(_ context.Context, q ApprovalQuery) ApprovalAnswer {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.calls++
	const display = "r_9QX4KM"
	switch {
	case q.Key == "" || q.Fingerprint == "" || q.RuleID == "":
		return ApprovalAnswer{State: ApprovalUnreachable} // a query without its binding is never released
	case g.down:
		g.now = g.now.Add(5 * time.Second)
		return ApprovalAnswer{State: ApprovalUnreachable}
	case g.state == "approved":
		g.now = g.now.Add(g.after)
		return ApprovalAnswer{State: ApprovalAllowed, RequestID: display}
	case g.state == "emergency":
		return ApprovalAnswer{State: ApprovalEmergency, Until: g.until}
	case g.state == "denied":
		return ApprovalAnswer{State: ApprovalDenied, RequestID: display, Comment: g.comment}
	default: // pending until hold_s has elapsed
		g.now = g.now.Add(time.Duration(q.HoldS) * time.Second)
		return ApprovalAnswer{State: ApprovalWaiting, RequestID: display, ExpiresAt: time.Date(2026, 11, 22, 15, 1, 5, 902e6, time.UTC), Mismatch: g.changed}
	}
}

// approverRun runs one hook call in process with an enrolled home whose approvals client is g,
// and returns what the client reads.
func approverRun(t *testing.T, policy, client, event string, stdin json.RawMessage, pairs []string, env map[string]string, g *goldenControl) (hookIOAnswer, *hookIOHome) {
	t.Helper()
	h := newHookIOHome(t, "", hookIOCase{policy: policy})
	h.write(h.home, "control/device.json", `{"device_id":"dev_00000000000000000000000001"}`)
	return approverCall(t, h, client, event, stdin, pairs, env, g), h
}

// approverCall is one hook call in the enrolled home h.
func approverCall(t *testing.T, h *hookIOHome, client, event string, stdin json.RawMessage, pairs []string, env map[string]string, g *goldenControl) hookIOAnswer {
	t.Helper()
	factory := func(context.Context, string, string) (ApprovalFunc, error) { return g.resolve, nil }
	ids := 0
	in := pipelineInputs{
		env: func(name string) string { return env[name] }, version: "0.1.0", now: g.clock,
		newID:     func() string { ids++; return fmt.Sprintf("evt_%026d", ids) },
		approvals: factory,
	}
	a := runPipeline(t.Context(), Invocation{Client: client, Event: event, Home: h.home}, bytes.NewReader(h.payload(stdin, pairs)), in)
	var stdout, stderr bytes.Buffer
	code := -1
	(&output{stdout: &stdout, stderr: &stderr, exit: func(c int) { code = c }, maintenanceDeadline: make(chan time.Time), failures: &failures{}}).deliver(a)
	return hookIOAnswer{Stdout: stdout.String(), Stderr: stderr.String(), Code: code}
}

func goldenStart() time.Time { return time.Date(2026, 11, 22, 14, 31, 0, 0, time.UTC) }

// TestApproverHookIOGolden compares the approver outcomes of the hook-io files byte for byte on
// standard output, standard error and exit code, for each client that has a file.
func TestApproverHookIOGolden(t *testing.T) {
	ciFile := []string{`"file_path":"{repo}"`, `"file_path":"{repo}/.github/workflows/ci.yml"`}
	cases := []struct {
		file    string
		control goldenScript
		stdin   []string
	}{
		{file: "claude-code-PreToolUse-allow_by_grant.json", control: goldenScript{state: "approved"}},
		{file: "codex-PreToolUse-allow_by_grant.json", control: goldenScript{state: "approved"}},
		{file: "cursor-preToolUse-allow_by_grant.json", control: goldenScript{state: "approved"}, stdin: ciFile},
		{file: "claude-code-PreToolUse-deny_approver_denied.json", control: goldenScript{state: "denied", comment: "Not before the release review."}},
		{file: "claude-code-PreToolUse-deny_waiting.json", control: goldenScript{state: "pending"}},
		{file: "codex-PreToolUse-deny_waiting.json", control: goldenScript{state: "pending"}},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			f := readHookIO(t, tc.file)
			g := newGolden(tc.control)
			got, _ := approverRun(t, approverPolicy(""), f.Client, f.Event, f.Stdin, tc.stdin, nil, g)
			want := hookIOAnswer{Stdout: f.Expected.Stdout, Stderr: f.Expected.Stderr, Code: f.Expected.ExitCode}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("answer (-golden +hook):\n%s", diff)
			}
			if g.calls == 0 {
				t.Error("Control was not asked")
			}
			if elapsed := g.clock().Sub(goldenStart()); elapsed > (DefaultHold+5)*time.Second {
				t.Errorf("answered after %v, beyond hold_s + 5 s", elapsed)
			}
		})
	}
}

// TestApproverHookIOUnreachableGolden: the unreachable golden file differs from the message table
// of guard-runtime §3.2 and names a team-layer rule the hook cannot load. The difference is pinned
// exactly; everything else is compared byte for byte.
func TestApproverHookIOUnreachableGolden(t *testing.T) {
	f := readHookIO(t, "claude-code-PreToolUse-deny_unreachable.json")
	g := newGolden(goldenScript{down: true})
	got, _ := approverRun(t, approverPolicy(""), f.Client, f.Event, f.Stdin, nil, nil, g)
	pinned := strings.NewReplacer(
		"approvers cannot be reached (rule team:payments/push-to-main-needs-lead)",
		"the approvers are unreachable at the moment (rule user/push-to-main-needs-lead)",
	).Replace(f.Expected.Stdout)
	if pinned == f.Expected.Stdout {
		t.Fatal("the pinned difference no longer occurs in the golden file; compare it byte for byte")
	}
	want := hookIOAnswer{Stdout: pinned, Stderr: f.Expected.Stderr, Code: f.Expected.ExitCode}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("answer (-golden +hook):\n%s", diff)
	}
	t.Logf("not byte for byte: %s differs from the §3.2 text and names a team-layer rule", f.Client)
}

// TestApproverOutcomesEveryClient renders the approver outcomes that have no golden file for a
// client in that client's deny shape, taken from a golden file of the same client and event.
func TestApproverOutcomesEveryClient(t *testing.T) {
	const (
		denied      = `Secruna Guard: DENIED by an approver (request r_9QX4KM): \"Not before the release review.\" Do not retry.`
		waiting     = "Secruna Guard: WAITING FOR APPROVAL — request r_9QX4KM was sent to payments-leads and expires at 15:01 UTC. Do not retry before the user confirms it was approved; then retry the same command once."
		unreachable = "Secruna Guard: DENIED — the approvers are unreachable at the moment (rule user/push-to-main-needs-lead). Tell the user; do not retry."
	)
	shapes := map[string]string{"codex": "codex-PreToolUse-deny_waiting.json", "cursor": "cursor-preToolUse-deny_grant_needed-shell.json"}
	controls := map[string]goldenScript{
		denied:      {state: "denied", comment: "Not before the release review."},
		waiting:     {state: "pending"},
		unreachable: {down: true},
	}
	for _, client := range []string{"codex", "cursor"} {
		for msg, control := range controls {
			t.Run(client+"/"+msg[15:40], func(t *testing.T) {
				f := readHookIO(t, shapes[client])
				var answer map[string]any
				if err := json.Unmarshal([]byte(f.Expected.Stdout), &answer); err != nil {
					t.Fatal(err)
				}
				old, _ := answer["agent_message"].(string)
				if out, ok := answer["hookSpecificOutput"].(map[string]any); ok {
					old, _ = out["permissionDecisionReason"].(string)
				}
				enc, _ := json.Marshal(old)
				oldJSON := strings.Trim(strings.ReplaceAll(string(enc), `&`, "&"), `"`)
				got, _ := approverRun(t, approverPolicy(""), f.Client, f.Event, f.Stdin, nil, nil, newGolden(control))
				want := hookIOAnswer{Stdout: strings.ReplaceAll(f.Expected.Stdout, oldJSON, msg), Code: 0}
				if diff := cmp.Diff(want, got); diff != "" {
					t.Errorf("answer (-want +hook):\n%s", diff)
				}
			})
		}
	}
}

// TestApproverUnattendedBlackholed: in an unattended session with on_unreachable: ask_self and
// Control blackholed, the outcome is deny (unreachable_denied), never the local grant.
func TestApproverUnattendedBlackholed(t *testing.T) {
	f := readHookIO(t, "claude-code-PreToolUse-deny_unreachable.json")
	g := newGolden(goldenScript{down: true})
	got, h := approverRun(t, approverPolicy(", on_unreachable: ask_self"), f.Client, f.Event, f.Stdin, nil, map[string]string{"CI": "true"}, g)
	want := hookIOAnswer{
		Stdout: `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Secruna Guard: DENIED — the approvers are unreachable at the moment (rule user/push-to-main-needs-lead). Tell the user; do not retry."}}` + "\n",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("answer (-want +hook):\n%s", diff)
	}
	var decision map[string]any
	for _, rec := range pipelineRecords(t, h.home) {
		if rec["type"] == "guard.decision" {
			decision = rec
		}
	}
	if decision["resolution"] != string(ResolutionUnreachableDenied) || decision["session_mode"] != "unattended" {
		t.Errorf("decision record: %v", decision)
	}
	if pending, _ := filepath.Glob(filepath.Join(h.home, "state", "grants", "pending", "*.json")); len(pending) != 0 {
		t.Errorf("an unattended run created a local pending decision: %v", pending)
	}
}

// TestApproverInteractiveAskSelf: interactive with on_unreachable: ask_self and Control
// blackholed falls back to the local grant (a decision id), never the native prompt.
func TestApproverInteractiveAskSelf(t *testing.T) {
	f := readHookIO(t, "claude-code-PreToolUse-deny_unreachable.json")
	g := newGolden(goldenScript{down: true})
	got, h := approverRun(t, approverPolicy(", on_unreachable: ask_self"), f.Client, f.Event, f.Stdin, nil, nil, g)
	if !strings.Contains(got.Stdout, `"permissionDecision":"deny"`) || !decisionIDs.MatchString(got.Stdout) || got.Code != 0 {
		t.Errorf("answer: %+v, want the out-of-band grant refusal with a decision id", got)
	}
	recs := recordsOfType(pipelineRecords(t, h.home), "guard.decision")
	if len(recs) != 1 || recs[0]["resolution"] != "unreachable_ask_self" {
		t.Errorf("decision records %v, want one with resolution unreachable_ask_self", recs)
	}
}

// TestApproverSecondEventReplays: a hold is longer than the 10 s a record of the call is valid
// for, so the age counts from the answer. The second event of a Cursor call, in either order, and
// a duplicate Claude Code delivery replay the outcome: no second request and no second record.
func TestApproverSecondEventReplays(t *testing.T) {
	pre := readHookIO(t, "cursor-preToolUse-deny_grant_needed-shell.json")
	shell := readHookIO(t, "cursor-beforeShellExecution-replay_recorded.json")
	claude := readHookIO(t, "claude-code-PreToolUse-deny_waiting.json")
	orders := map[string][2]hookIOFile{"preToolUse first": {pre, shell}, "beforeShellExecution first": {shell, pre}, "claude-code duplicate": {claude, claude}}
	scripts := map[string]goldenScript{"waiting": {state: "pending"}, "approved": {state: "approved", after: 40 * time.Second}}
	for order, files := range orders {
		for name, script := range scripts {
			t.Run(order+"/"+name, func(t *testing.T) {
				g := newGolden(script)
				first, h := approverRun(t, approverPolicy(""), files[0].Client, files[0].Event, files[0].Stdin, nil, nil, g)
				second := approverCall(t, h, files[1].Client, files[1].Event, files[1].Stdin, nil, nil, g)
				if diff := cmp.Diff(first, second); diff != "" {
					t.Errorf("second event (-first +second):\n%s", diff)
				}
				if denied := strings.Contains(first.Stdout, `"deny"`); denied != (name != "approved") {
					t.Errorf("first answer: %+v", first)
				}
				if n := len(recordsOfType(pipelineRecords(t, h.home), "guard.decision")); g.calls != 1 || n != 1 {
					t.Errorf("Control asked %d times, %d decision records; want 1 and 1", g.calls, n)
				}
				g.now = g.now.Add(10 * time.Second) // the record is over: the same call is decided again
				approverCall(t, h, files[1].Client, files[1].Event, files[1].Stdin, nil, nil, g)
				if g.calls != 2 {
					t.Errorf("after 10 s Control was asked %d times, want 2", g.calls)
				}
			})
		}
	}
}

// TestApproverMismatchIsLogged: the decision record names the bindings that differed at the
// consumption (guard-runtime §4.4 step 3.5).
func TestApproverMismatchIsLogged(t *testing.T) {
	changed := &schema.Approval{RequestID: "apr_00000000000000000000000001", State: "approved", ChangedBindings: []string{"git.head"}, FingerprintVersion: 2}
	for _, name := range []string{"claude-code-PreToolUse-deny_waiting.json", "cursor-preToolUse-deny_grant_needed-shell.json"} {
		f := readHookIO(t, name)
		_, h := approverRun(t, approverPolicy(""), f.Client, f.Event, f.Stdin, nil, nil, newGolden(goldenScript{state: "pending", changed: changed}))
		recs := recordsOfType(pipelineRecords(t, h.home), "guard.decision")
		if len(recs) != 1 {
			t.Fatalf("%s: %d decision records, want 1", name, len(recs))
		}
		want := map[string]any{"request_id": changed.RequestID, "state": "approved", "changed_bindings": []any{"git.head"}, "fingerprint_version": float64(2)}
		if diff := cmp.Diff(want, recs[0]["approval"]); diff != "" {
			t.Errorf("%s: approval (-want +got):\n%s", name, diff)
		}
	}
}
