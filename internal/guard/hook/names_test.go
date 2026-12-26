// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/policy"
)

// describes fails the test unless the catalogue description of the rule id contains says.
func describes(t *testing.T, id, says string) {
	t.Helper()
	if text, ok := policy.RuleTextOf(id); !ok || !strings.Contains(text.Description, says) {
		t.Errorf("%s: the description %q does not say %q", id, text.Description, says)
	}
}

// TestPolicyStaleDescription: the description of builtin/policy-stale is what the hook does. An
// unattended call is blocked once the policy is older than the limit, and is decided by the
// policy again after the next fetch.
func TestPolicyStaleDescription(t *testing.T) {
	describes(t, staleRuleID, "Guard blocks it until the device has fetched the current policy.")
	home := pipelineHome(t)
	fetched := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	limit := map[string]any{"max_age_hours": 24}
	writeMembership(t, home, limit, fetched.Format("2006-01-02T15:04:05.000Z"))
	now := fetched.Add(25 * time.Hour)
	run := staleHarness(t, home, &now)
	if r := run(staleAuto, true); r.record["decision"] != "blocked" || r.record["rule_id"] != staleRuleID {
		t.Fatalf("before the fetch: %v", r.record)
	}
	writeMembership(t, home, limit, now.Format("2006-01-02T15:04:05.000Z"))
	if r := run(staleAuto, true); r.record["decision"] != "auto" || r.record["rule_id"] == staleRuleID {
		t.Fatalf("after the fetch: %v", r.record)
	}
}

// TestInternalErrorDescription: the description of builtin/internal-error is the failure rule of
// guard-runtime §9.1. An action is blocked, except under a policy that only observes and in a
// developer's session whose policy sets on_error to allow.
func TestInternalErrorDescription(t *testing.T) {
	describes(t, internalErrorRuleID, "It blocks the action, unless your policy only observes or lets a developer's session go on after an error.")
	for _, tc := range []struct {
		name string
		rule failureRule
		code int
	}{
		{"nothing known", failureRule{}, exitFailClosed},
		{"interactive", failureRule{interactive: true}, exitFailClosed},
		{"observe", failureRule{observe: true}, 0},
		{"interactive, on_error allow", failureRule{interactive: true, onErrorAllow: true}, 0},
		{"unattended, on_error allow", failureRule{onErrorAllow: true}, exitFailClosed},
	} {
		known := &failures{}
		known.snapshot.Store(&failureSnapshot{rule: tc.rule, client: "claude-code", event: "PreToolUse"})
		if got := known.render(FailurePolicyInvalid); got.code != tc.code {
			t.Errorf("%s: exit code %d, want %d", tc.name, got.code, tc.code)
		}
	}
}
