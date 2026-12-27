// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/compile/runtimecache"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

const staleNoteText = "Note: this device has not received its organisation's policy for more than 24 hours."

// writeMembership writes a held membership envelope with the given policy member (nil: none) and
// state/sync.json with the time of the last successful membership fetch ("" leaves the member out).
func writeMembership(t *testing.T, home string, membershipPolicy any, lastFetch string) {
	t.Helper()
	doc := map[string]any{"schema": "secruna.membership/v1", "org_id": "org_01000000000000000000000001"}
	if membershipPolicy != nil {
		doc["policy"] = membershipPolicy
	}
	payload, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	env, err := json.Marshal(map[string]any{
		"payloadType": "application/vnd.secruna.membership.v1+json",
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"signatures":  []map[string]string{{"keyid": "acme", "sig": "AA=="}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sync := map[string]any{"server_time_offset_ms": 0}
	if lastFetch != "" {
		sync["last_membership_success_at"] = lastFetch
	}
	st, err := json.Marshal(sync)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"control/membership.dsse.json": env, "state/sync.json": st} {
		path := filepath.Join(home, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Stage the payload digest through the same cache entry point used after sync verification.
	mode := policy.ModeEnforce
	local, err := os.ReadFile(filepath.Join(home, "policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(local), "mode: observe") {
		mode = policy.ModeObserve
	}
	held := &runtimecache.Held{
		Bundle: policy.Digest([]byte("acme")), Membership: policy.Digest(payload), Version: 1, Mode: mode,
		Docs: []policy.Input{{Data: []byte("version: 1\nname: acme\nrules: []\n"), File: "acme", Layer: policy.LayerOrg}},
	}
	if err := Precompile(t.Context(), home, "0.0.0-test", func(string) string { return "" },
		func() time.Time { return time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC) }, held); err != nil {
		t.Fatal(err)
	}
}

type staleRun struct {
	record map[string]any
	out    answer
}

// staleHarness runs the real hook on home at the moved clock *now.
func staleHarness(t *testing.T, home string, now *time.Time) func(command string, unattended bool) staleRun {
	repo := t.TempDir()
	calls := 0
	return func(command string, unattended bool) staleRun {
		t.Helper()
		calls++
		env := func(key string) string {
			if key == "SECRUNA_UNATTENDED" && unattended {
				return "1"
			}
			return ""
		}
		// An unattended signal latches for its session (SEC-28), so each mode has its own session.
		session := "acme-interactive"
		if unattended {
			session = "acme-unattended"
		}
		raw, err := json.Marshal(map[string]any{
			"session_id": session, "cwd": repo, "permission_mode": "default", "hook_event_name": "PreToolUse",
			"tool_name": "Bash", "tool_input": map[string]any{"command": command}, "tool_use_id": fmt.Sprintf("stale-%d", calls),
		})
		if err != nil {
			t.Fatal(err)
		}
		clock := func() time.Time { return *now }
		in := pipelineInputs{env: env, version: "0.0.0-test", now: clock, newID: func() string { return fmt.Sprintf("evt_%026d", calls) }}
		out := runPipeline(t.Context(), Invocation{Client: "claude-code", Event: "PreToolUse", Home: home}, strings.NewReader(string(raw)), in)
		recs := recordsOfType(pipelineRecords(t, home), "guard.decision")
		if len(recs) == 0 {
			return staleRun{out: out}
		}
		return staleRun{record: recs[len(recs)-1], out: out}
	}
}

const (
	staleAuto = "ls"                        // default/shell.read: auto
	staleAsk  = "git push origin feature/x" // default/shell.publish: ask, route self
)

// TestPolicyStale: SEC-159 (guard-runtime §14.5) through the real hook with a moved clock. With a
// limit of 24 hours, 25 hours after the last membership fetch every decision of an unattended session
// is blocked by builtin/policy-stale and an interactive Ask carries the stale-policy note; at 23
// hours both behave as before.
func TestPolicyStale(t *testing.T) {
	home := pipelineHome(t)
	fetched := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	writeMembership(t, home, map[string]any{"max_age_hours": 24}, fetched.Format("2006-01-02T15:04:05.000Z"))
	now := fetched.Add(23 * time.Hour)
	run := staleHarness(t, home, &now)

	if r := run(staleAuto, true); r.record["rule_id"] == "builtin/policy-stale" || r.record["decision"] != "auto" {
		t.Fatalf("23 h, unattended: %v", r.record)
	}
	if r := run(staleAsk, false); r.record["decision"] != "ask" || strings.Contains(r.out.stdout+r.out.stderr, staleNoteText) {
		t.Fatalf("23 h, interactive ask: %v %q", r.record, r.out.stdout)
	}

	now = fetched.Add(25 * time.Hour)
	r := run(staleAuto, true)
	if r.record["decision"] != "blocked" || r.record["rule_id"] != "builtin/policy-stale" || r.record["enforced"] != true {
		t.Fatalf("25 h, unattended: %v", r.record)
	}
	if r.record["reason"] != "policy_stale" {
		t.Fatalf("stale decision reason = %v, want policy_stale", r.record["reason"])
	}
	want := "this device has not received its organisation's policy for more than 24 hours, so unattended runs are stopped (rule builtin/policy-stale)"
	if !strings.Contains(r.out.stdout+r.out.stderr, want) {
		t.Fatalf("25 h, unattended message: stdout=%q stderr=%q", r.out.stdout, r.out.stderr)
	}
	if r = run(staleAsk, true); r.record["rule_id"] != "builtin/policy-stale" || r.record["decision"] != "blocked" {
		t.Fatalf("25 h, unattended ask: %v", r.record)
	}
	if r = run(staleAsk, false); r.record["decision"] != "ask" || r.record["rule_id"] == "builtin/policy-stale" || !strings.Contains(r.out.stdout+r.out.stderr, staleNoteText) {
		t.Fatalf("25 h, interactive ask: %v %q", r.record, r.out.stdout)
	}
	if r = run(staleAuto, false); r.record["decision"] != "auto" {
		t.Fatalf("25 h, interactive auto changed: %v", r.record)
	}
}

// TestPolicyStaleWaiting: an interactive call that waits for an approver carries the note beyond the limit, after
// the normal waiting text, and the unchanged waiting text below the limit.
func TestPolicyStaleWaiting(t *testing.T) {
	const waiting = "Do not retry before the user confirms it was approved; then retry the same command once."
	for _, c := range []struct {
		age  time.Duration
		note string
	}{{23 * time.Hour, ""}, {25 * time.Hour, " " + staleNoteText}} {
		t.Run(c.age.String(), func(t *testing.T) {
			f := readHookIO(t, "claude-code-PreToolUse-deny_waiting.json")
			g := newGolden(goldenScript{state: "pending"})
			h := newHookIOHome(t, "", hookIOCase{policy: approverPolicy("")})
			h.write(h.home, "control/device.json", `{"device_id":"dev_00000000000000000000000001"}`)
			writeMembership(t, h.home, map[string]any{"max_age_hours": 24}, goldenStart().Add(-c.age).Format(time.RFC3339Nano))
			in := pipelineInputs{
				env: func(string) string { return "" }, version: "0.0.0-test", now: g.clock,
				newID:     func() string { return fmt.Sprintf("evt_%026d", 1) },
				approvals: func(context.Context, string, string) (ApprovalFunc, error) { return g.resolve, nil },
			}
			out := runPipeline(t.Context(), Invocation{Client: f.Client, Event: f.Event, Home: h.home}, bytes.NewReader(h.payload(f.Stdin, nil)), in)
			var got struct {
				Output struct {
					Decision string `json:"permissionDecision"`
					Reason   string `json:"permissionDecisionReason"`
				} `json:"hookSpecificOutput"`
			}
			if err := json.Unmarshal([]byte(out.stdout), &got); err != nil {
				t.Fatalf("%v: %+v", err, out)
			}
			if got.Output.Decision != "deny" || !strings.Contains(got.Output.Reason, "WAITING FOR APPROVAL") || !strings.HasSuffix(got.Output.Reason, waiting+c.note) {
				t.Fatalf("waiting answer: %+v, want the waiting text followed by %q", got.Output, c.note)
			}
		})
	}
}

// TestPolicyStaleUnset: without the setting, or without a held membership, nothing changes at any age.
func TestPolicyStaleUnset(t *testing.T) {
	fetched := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	for name, write := range map[string]func(t *testing.T, home string){
		"setting unset": func(t *testing.T, home string) {
			writeMembership(t, home, nil, fetched.Format("2006-01-02T15:04:05.000Z"))
		},
		"no membership": func(*testing.T, string) {},
	} {
		t.Run(name, func(t *testing.T) {
			home := pipelineHome(t)
			write(t, home)
			now := fetched.Add(10000 * time.Hour)
			run := staleHarness(t, home, &now)
			if r := run(staleAuto, true); r.record["decision"] != "auto" || r.record["rule_id"] == "builtin/policy-stale" {
				t.Fatalf("unattended: %v", r.record)
			}
			if r := run(staleAsk, false); r.record["decision"] != "ask" || strings.Contains(r.out.stdout+r.out.stderr, "Note: this device") {
				t.Fatalf("interactive: %v %q", r.record, r.out.stdout)
			}
		})
	}
}

// TestPolicyStaleFailsClosed: a limit without a readable fetch time, or a fetch time after the
// corrected clock (clock set back), is stale; an unreadable membership never removes the limit.
func TestPolicyStaleFailsClosed(t *testing.T) {
	fetched := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	cases := map[string]struct {
		write func(t *testing.T, home string)
		now   time.Time
	}{
		"no fetch time": {func(t *testing.T, home string) {
			writeMembership(t, home, map[string]any{"max_age_hours": 24}, "")
		}, fetched},
		"unparsable fetch time": {func(t *testing.T, home string) {
			writeMembership(t, home, map[string]any{"max_age_hours": 24}, "yesterday")
		}, fetched},
		"clock set back": {func(t *testing.T, home string) {
			writeMembership(t, home, map[string]any{"max_age_hours": 24}, fetched.Format("2006-01-02T15:04:05.000Z"))
		}, fetched.Add(-time.Hour)},
		"limit below the minimum": {func(t *testing.T, home string) {
			writeMembership(t, home, map[string]any{"max_age_hours": 1}, fetched.Format("2006-01-02T15:04:05.000Z"))
		}, fetched},
		"unreadable membership": {func(t *testing.T, home string) {
			writeMembership(t, home, map[string]any{"max_age_hours": 24}, fetched.Format("2006-01-02T15:04:05.000Z"))
			if err := os.WriteFile(filepath.Join(home, "control", "membership.dsse.json"), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, fetched},
		"deleted membership": {func(t *testing.T, home string) {
			writeMembership(t, home, map[string]any{"max_age_hours": 24}, fetched.Format(time.RFC3339Nano))
			if err := os.Remove(filepath.Join(home, "control", "membership.dsse.json")); err != nil {
				t.Fatal(err)
			}
		}, fetched},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			home := pipelineHome(t)
			c.write(t, home)
			now := c.now
			r := staleHarness(t, home, &now)(staleAuto, true)
			if r.record != nil && r.record["decision"] == "auto" && r.record["enforced"] == true {
				t.Fatalf("allowed: %v", r.record)
			}
			if r.out.code == 0 && r.out.stdout == "" {
				t.Fatalf("no objection: %+v", r.out)
			}
			if r.record["decision"] != "blocked" || r.record["rule_id"] != staleRuleID || r.record["reason"] != staleReason || r.record["enforced"] != true {
				t.Fatalf("missing stale-policy denial: %v %+v", r.record, r.out)
			}
		})
	}
}

func TestPolicyStalePreservesObservedBlock(t *testing.T) {
	for _, decision := range []string{"auto", "ask", "blocked"} {
		t.Run(decision, func(t *testing.T) {
			d := schema.Decision{Decision: "auto", Mode: "observe", Would: &schema.Would{
				Decision: decision, RuleID: "acme/rule", Reason: "Policy rule.",
			}}
			got := staleDecision(d, true, true)
			if decision == "blocked" {
				if !reflect.DeepEqual(got, d) {
					t.Fatalf("observed policy block lost: got %+v, want %+v", got.Would, d.Would)
				}
			} else if got.Would == nil || got.Would.Decision != "blocked" || got.Would.RuleID != staleRuleID || got.Would.Reason != staleReason {
				t.Fatalf("missing observed stale block: %+v", got)
			}
			if got.Decision != "auto" || got.Enforced {
				t.Fatalf("observe enforced a decision: %+v", got)
			}
		})
	}
}

// TestPolicyStaleObserve: in observe mode the record says "would have blocked" and nothing is blocked.
func TestPolicyStaleObserve(t *testing.T) {
	home := pipelineHome(t)
	path := filepath.Join(home, "policy.yaml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, []byte(strings.Replace(string(raw), "mode: enforce", "mode: observe", 1)), 0o600); err != nil { //nolint:gosec // G703: the test's own temporary home.
		t.Fatal(err)
	}
	fetched := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	writeMembership(t, home, map[string]any{"max_age_hours": 24}, fetched.Format("2006-01-02T15:04:05.000Z"))
	now := fetched.Add(25 * time.Hour)
	r := staleHarness(t, home, &now)(staleAuto, true)
	would, _ := r.record["would"].(map[string]any)
	if r.record["decision"] != "auto" || would["rule_id"] != "builtin/policy-stale" || would["decision"] != "blocked" || r.out.code != 0 {
		t.Fatalf("observe: %v %+v", r.record, r.out)
	}
}
