// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"errors"
	"math/rand/v2"
	"testing"
)

// observeRuns is the number of generated decisions. The generator is seeded with constants, so
// that every run checks the same inputs (no property-testing library is a dependency).
const observeRuns = 2000

func pickOne[T any](r *rand.Rand, list ...T) T { return list[r.IntN(len(list))] }

// randomRequest returns a request for a random decision in the given mode: every decision word
// (and unknown ones), every route, both session modes (and an unknown one), with and without
// pause, enrolment, skip_native_prompt, the unattended transform, a native prompt and a grant.
func randomRequest(r *rand.Rand, mode string) (Request, Resolver, *fakeGrants) {
	d := decision(
		pickOne(r, "auto", "ask", "blocked", "", "bogus"),
		pickOne(r, "", "self", "approvers:security", "approvers:", "everyone"),
		mode,
		pickOne(r, "interactive", "unattended", ""),
	)
	d.RuleID = pickOne(r, testRule, "builtin/guard-files-write", "")
	d.ActionFingerprint = pickOne(r, testFP, "")
	if r.IntN(2) == 0 {
		yes := true
		d.SkipNativePrompt = &yes
	}
	if r.IntN(2) == 0 {
		yes := true
		d.UnattendedTransform = &yes
	}
	req := request(d)
	req.PermissionMode = pickOne(r, "default", "plan", "bypassPermissions", "")
	req.Paused, req.Enrolled, req.OnErrorAllow = r.IntN(2) == 0, r.IntN(2) == 0, r.IntN(2) == 0
	req.AgentHint = pickOne(r, "", testHint)
	req.StaleHours = pickOne(r, 0, 30)

	g := pickOne(r, withGrant(), &fakeGrants{dID: testDID}, &fakeGrants{createErr: errors.New("disk full")},
		&fakeGrants{consumeErr: errors.New("unreadable")})
	res := Resolver{NativePrompt: pickOne(r, claudeNative(), nil)}
	if r.IntN(4) != 0 {
		res.Grants = g
	}
	return req, res, g
}

// TestObserveNeverBlocksOrPrompts is acceptance criterion 3 (FR-3.9): with mode observe every
// decision yields no_objection, with no message and no grant consumed or created.
func TestObserveNeverBlocksOrPrompts(t *testing.T) {
	r := rand.New(rand.NewPCG(0x5ec, 0x237)) //nolint:gosec // G404: deterministic test generator, not a secret
	for i := range observeRuns {
		req, res, g := randomRequest(r, "observe")
		got := res.Resolve(t.Context(), req)
		if got.Outcome != NoObjection || got.Message != "" || got.DecisionID != "" || got.Resolution != ResolutionNone {
			t.Fatalf("run %d: decision %q route %q session %q: got %+v", i, req.Decision, req.Route, req.SessionMode, got)
		}
		if want := req.Decision == "auto"; got.Enforced != want {
			t.Fatalf("run %d: enforced %v for decision %q", i, got.Enforced, req.Decision)
		}
		if len(g.consumed) != 0 || len(g.created) != 0 {
			t.Fatalf("run %d: observe touched the grant store: %d consumed, %d created", i, len(g.consumed), len(g.created))
		}
	}
}

// TestObservePropertyCanFail is the negative control of the property: the same generator in
// enforce mode does produce blocking and prompting outcomes, so the property is not vacuous.
func TestObservePropertyCanFail(t *testing.T) {
	r := rand.New(rand.NewPCG(0x5ec, 0x237)) //nolint:gosec // G404: deterministic test generator, not a secret
	seen := map[Outcome]bool{}
	for range observeRuns {
		req, res, _ := randomRequest(r, "enforce")
		seen[res.Resolve(t.Context(), req).Outcome] = true
	}
	for _, o := range []Outcome{Deny, DenyGrantNeeded, AskNative, FailClosed} {
		if !seen[o] {
			t.Errorf("enforce mode never produced %s: the generator does not reach it", o)
		}
	}
}
