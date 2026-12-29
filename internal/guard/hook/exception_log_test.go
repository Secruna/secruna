// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/pkg/policy"
)

// TestPipelineExceptionLogged: an exception written by guard except add, expiring 10 days
// ahead, makes the hook follow it for a matching action, and the decision record the hook
// itself writes to the event log carries its exception_id. After expiry the rule applies again
// and the record carries no exception_id.
func TestPipelineExceptionLogged(t *testing.T) {
	h := &hookIOHome{t: t, home: privateDir(t)}
	repo := observeRepo(t)
	user := "version: 1\nname: acme\nmode: enforce\n"
	h.write(h.home, "policy.yaml", user)
	text := "version: 1\nname: acme-repo\nmode: enforce\nrules:\n" +
		"  - {id: no-fetch, when: {kind: net_fetch}, then: blocked, reason: No fetch., relaxable_by: [user]}\n"
	h.write(repo, ".secruna/policy.yaml", text)
	now := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	trust := state.TrustStore{Home: h.home, Now: clock, Log: func(context.Context, string, string, string) error { return nil }}
	if _, err := trust.Trust(t.Context(), repo, "", []byte(text), state.TrustLint{}); err != nil {
		t.Fatal(err)
	}
	ids, calls := 0, 0
	in := pipelineInputs{
		env: func(string) string { return "" }, version: "0.0.0-test", now: clock,
		newID: func() string { ids++; return fmt.Sprintf("evt_%026d", ids) },
	}
	last := func() map[string]any {
		t.Helper()
		calls++
		raw := fmt.Sprintf(`{"session_id":"acme","cwd":%q,"tool_name":"WebFetch","tool_input":{"url":"https://example.com/","prompt":"Read"},"tool_use_id":"call-%d"}`, repo, calls)
		out := runPipeline(t.Context(), Invocation{Client: "claude-code", Event: "PreToolUse", Home: h.home}, strings.NewReader(raw), in)
		if out.kind != "" || out.code != 0 {
			t.Fatalf("pipeline failed: %+v", out)
		}
		recs := pipelineRecords(t, h.home)
		rec := recs[len(recs)-1]
		if rec["type"] != "guard.decision" {
			t.Fatalf("last record: %+v", rec)
		}
		return rec
	}
	if rec := last(); rec["decision"] != "blocked" || rec["exception_id"] != nil {
		t.Fatalf("before the exception: %+v", rec)
	}
	store := state.ExceptionStore{Home: h.home, Now: clock, Log: func(context.Context, string, string, string, string) error { return nil }}
	base := []policy.Input{{Data: []byte(text), File: "repo", Layer: policy.LayerRepo}, {Data: []byte(user), File: "user-0-policy", Layer: policy.LayerUser}}
	x, diags, err := store.Add(t.Context(), state.ExceptionRequest{
		Rule: "repo/no-fetch", When: "{kind: net_fetch}", Then: "auto", Reason: "Release rehearsal.", Expires: "2026-12-06", GrantedBy: "alice",
	}, base)
	if err != nil {
		t.Fatalf("Add: %v %v", err, diags)
	}
	if rec := last(); rec["decision"] != "auto" || rec["exception_id"] != x.ID {
		t.Fatalf("with the exception: decision %v, exception_id %v; want auto, %s", rec["decision"], rec["exception_id"], x.ID)
	}
	now = now.AddDate(0, 0, 11)
	if rec := last(); rec["decision"] != "blocked" || rec["exception_id"] != nil {
		t.Fatalf("after expiry: %+v", rec)
	}
}
