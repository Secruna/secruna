// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// claudeDelivery runs deliveries of one Claude Code call that the default policy refuses
// without a person, and returns the path of its duplicate record.
func claudeDelivery(t *testing.T, home string) (deliver func() []any, record string) {
	t.Helper()
	raw := string(nativePipelinePayload(t, []byte(`{"session_id":"acme","tool_name":"Bash","tool_input":{"command":"git push origin main"},"tool_use_id":"call-1"}`)))
	env := func(key string) string {
		if key == "SECRUNA_UNATTENDED" {
			return "1"
		}
		return ""
	}
	n := 0
	deliver = func() []any {
		got := runPipeline(t.Context(), Invocation{Client: "claude-code", Event: "PreToolUse", Home: home}, strings.NewReader(raw), pipelineInputs{
			env: env, version: "0.0.0-test", now: recordTime, newID: func() string { n++; return fmt.Sprintf("evt_%026d", n) },
		})
		return []any{got.stdout, got.stderr, got.code, got.kind}
	}
	return deliver, filepath.Join(home, "state", "dedup", dedupKey("claude-code", "call-1", "PreToolUse", "", ""))
}

// A process that ends between the append and the publication of its answer leaves a decision
// without a duplicate record. The next delivery is evaluated and logged again: a second record
// of a call is possible, an answer without any record is not.
func TestPipelineCrashBeforePublication(t *testing.T) {
	home := pipelineHome(t)
	deliver, record := claudeDelivery(t, home)
	first := deliver()
	if err := os.Remove(record); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		if diff := cmp.Diff(first, deliver()); diff != "" {
			t.Errorf("delivery %d after the crash (-first +got): %s", i, diff)
		}
		if n := len(recordsOfType(pipelineRecords(t, home), "guard.decision")); n != 2 {
			t.Errorf("delivery %d after the crash: %d decisions, want 2", i, n)
		}
	}
}

// A duplicate record that the hook cannot have written is not replayed: the call is evaluated,
// the answer is the policy's and state.unreadable is logged. The complete record is the control.
func TestPipelineInvalidDuplicateNotReplayed(t *testing.T) {
	allow := dedupRecord{CreatedAt: recordTime(), Result: Result{Outcome: NoObjection, Enforced: true, Resolution: ResolutionNone}, RuleID: "default/other", EventID: fmt.Sprintf("evt_%026d", 9)}
	stored := func(change func(*dedupRecord)) string {
		rec := allow
		change(&rec)
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	for _, tc := range []struct {
		name, raw string
		replayed  bool
	}{
		{"complete", stored(func(*dedupRecord) {}), true},
		{"no rule", stored(func(r *dedupRecord) { r.RuleID = "" }), false},
		{"no event id", stored(func(r *dedupRecord) { r.EventID = "" }), false},
		{"unknown outcome", stored(func(r *dedupRecord) { r.Result.Outcome = "allow" }), false},
		{"resolution of another outcome", stored(func(r *dedupRecord) { r.Result.Resolution = ResolutionLocalGrant }), false},
		{"grant needed without its id", stored(func(r *dedupRecord) {
			r.Result.Outcome, r.Result.Resolution = DenyGrantNeeded, ResolutionLocalGrantPending
		}), false},
		{"not JSON", "{", false},
		{"empty, as after a power failure", "", false},
		{"zeros, as after a power failure", strings.Repeat("\x00", 512), false},
		{"too large", stored(func(r *dedupRecord) { r.Result.Message = strings.Repeat("a", 1<<20) }), false},
		{"too deep", `{"result":` + strings.Repeat("[", 20000) + strings.Repeat("]", 20000) + "}", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := pipelineHome(t)
			deliver, record := claudeDelivery(t, home)
			refused := deliver()
			if err := os.WriteFile(record, []byte(tc.raw), 0o600); err != nil {
				t.Fatal(err)
			}
			if same := cmp.Equal(refused, deliver()); same == tc.replayed {
				t.Errorf("answer of the policy = %t, want %t", same, !tc.replayed)
			}
			recs := pipelineRecords(t, home)
			decisions, failures := 2, 1
			if tc.replayed {
				decisions, failures = 1, 0
			}
			if n := len(recordsOfType(recs, "guard.decision")); n != decisions {
				t.Errorf("%d decisions, want %d", n, decisions)
			}
			if n := len(recordsOfType(recs, "guard.error")); n != failures {
				t.Errorf("%d errors, want %d", n, failures)
			}
		})
	}
}
