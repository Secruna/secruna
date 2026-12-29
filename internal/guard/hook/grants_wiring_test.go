// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/adapters/cursor"
	"github.com/secruna/secruna/internal/guard/grants"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
)

// The whole flow of a local grant: the refused call leaves a pending decision that describes it
// to the person who approves, the approved retry is allowed once, and the log carries each grant
// event after the decision it belongs to.
func TestPipelineGrantFlow(t *testing.T) {
	c := newCursorCall(t)
	clock := recordTime()
	at := func(in *pipelineInputs) { in.now = func() time.Time { return clock } }
	types := func() []string {
		var out []string
		for _, r := range pipelineRecords(t, c.home) {
			typ, _ := r["type"].(string)
			out = append(out, typ)
		}
		return out
	}

	if got := permission(t, c.run(cursor.EventPreToolUse, at)); got != "deny" {
		t.Fatalf("permission %q before the approval, want deny", got)
	}
	files, err := filepath.Glob(filepath.Join(c.home, "state", "grants", "pending", "*.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("pending decisions: %q (%v), want one", files, err)
	}
	store := grants.Store{Home: c.home, Now: func() time.Time { return clock }}
	rec, err := store.Pending(t.Context(), strings.TrimSuffix(filepath.Base(files[0]), ".json"))
	if err != nil {
		t.Fatal(err)
	}
	decision := recordsOfType(pipelineRecords(t, c.home), "guard.decision")[0]
	if rec.Client != "cursor" || rec.NativeTool == "" || rec.Kind != "shell" || rec.Summary != cursorCommand ||
		rec.CWD == "" || rec.Reason == "" || rec.SessionMode != string(ModeInteractive) {
		t.Errorf("the pending decision does not describe the call: %+v", rec)
	}
	if rec.EventID != decision["id"] || rec.RuleID != decision["rule_id"] || rec.ActionFingerprint != decision["action_fingerprint"] {
		t.Errorf("the pending decision %+v does not name the decision record %v", rec, decision)
	}

	if err := store.Approve(t.Context(), rec); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"allow", "deny"} { // a grant is used once
		clock = clock.Add(20 * time.Second) // past the window in which the recorded answer is replayed
		if got := permission(t, c.run(cursor.EventPreToolUse, at)); got != want {
			t.Fatalf("permission %q after the approval, want %s", got, want)
		}
	}
	if diff := cmp.Diff([]string{
		"guard.decision", "guard.grant.created", "guard.decision", "guard.grant.consumed", "guard.decision", "guard.grant.created",
	}, types()); diff != "" {
		t.Errorf("records (-want +got): %s", diff)
	}
	consumed := recordsOfType(pipelineRecords(t, c.home), "guard.grant.consumed")
	for _, r := range consumed {
		lifecycle, _ := r["lifecycle"].(map[string]any)
		if lifecycle["decision_ref"] != auditDecisionRef(rec.DecisionRef) {
			t.Errorf("consumed decision_ref %v, want %s", lifecycle["decision_ref"], auditDecisionRef(rec.DecisionRef))
		}
	}
}

// Of parallel calls that race for one grant through the store wiring of the hook, exactly one is
// allowed and reports the grant consumed; every other one gets a decision id of its own.
func TestLocalGrantsConcurrentConsume(t *testing.T) {
	const calls = 100
	home := t.TempDir()
	req := decision("ask", "self", "enforce", "interactive")
	setup := newLocalGrants(home, recordTime, action.Action{}, testReason, new([]grantEvent))
	did, err := setup.CreatePending(t.Context(), GrantRef{Fingerprint: req.ActionFingerprint, RuleID: req.RuleID, EventID: "evt_setup"})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := setup.store.Pending(t.Context(), did)
	if err != nil {
		t.Fatal(err)
	}
	if err := setup.store.Approve(t.Context(), rec); err != nil {
		t.Fatal(err)
	}

	results, events := make([]Result, calls), make([][]grantEvent, calls)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range calls {
		wg.Go(func() {
			r := Resolver{Grants: newLocalGrants(home, recordTime, action.Action{}, testReason, &events[i])}
			call := req
			call.EventID = fmt.Sprintf("evt_%d", i)
			<-start
			results[i] = r.Resolve(t.Context(), call)
		})
	}
	close(start)
	wg.Wait()

	allowed, ids := 0, map[string]bool{}
	for i, res := range results {
		want := grants.EventCreated
		if res.Outcome == AllowByGrant {
			allowed++
			want = grants.EventConsumed
		}
		if res.Outcome == DenyGrantNeeded {
			ids[res.DecisionID] = true
		}
		if len(events[i]) != 1 || events[i][0].typ != want {
			t.Errorf("call %d (%s): events %+v, want one %s", i, res.Outcome, events[i], want)
		}
	}
	if allowed != 1 || len(ids) != calls-1 {
		t.Errorf("%d calls allowed and %d decision ids, want 1 and %d", allowed, len(ids), calls-1)
	}
}

// The description names what the call does; the values an agent chose are redacted, and the
// arguments of an MCP call appear by name only.
func TestDescribeCall(t *testing.T) {
	marker := syntheticSecrets()["github_token:1"]
	for _, tc := range []struct {
		name string
		call action.Action
		want string
	}{
		{"shell", action.Action{Kind: "shell", Shell: &schema.ActionShell{Command: "curl -d " + marker}}, "curl -d [REDACTED:github_token]"},
		{"mcp", action.Action{Kind: "mcp_call", MCP: &schema.ActionMCP{Server: "acme", Tool: "deploy", ArgKeys: []string{"env", "tag"}, Args: []byte(`{"env":"` + marker + `"}`)}}, "mcp acme.deploy {env, tag}"},
		{"write", action.Action{Kind: "file_write", Paths: []schema.PathRef{{Path: "/repo/a"}, {Path: "/repo/b"}}}, "write /repo/a /repo/b"},
		{"fetch", action.Action{Kind: "net_fetch", Fetch: &schema.Fetch{URL: "https://example.com/"}}, "fetch https://example.com/"},
		{"other", action.Action{Kind: "other", NativeTool: "Task"}, "Task"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.call.CWD = "/repo/" + marker
			got := describeCall(tc.call)
			if got.Summary != tc.want {
				t.Errorf("summary %q, want %q", got.Summary, tc.want)
			}
			if strings.Contains(got.CWD, marker) || !strings.Contains(got.CWD, "[REDACTED:") {
				t.Errorf("cwd %q is not redacted", got.CWD)
			}
		})
	}
}
