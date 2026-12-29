// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/guard/state"
)

// TestPipelineRepositoryTrust exercises the production trust callback, cache and log.
func TestPipelineRepositoryTrust(t *testing.T) {
	h := &hookIOHome{t: t, home: privateDir(t)}
	repo := observeRepo(t)
	h.write(h.home, "policy.yaml", "version: 1\nname: acme\nmode: enforce\nrules:\n  - {id: fetch, when: {kind: net_fetch}, then: auto, reason: Fetch.}\n")
	text := "version: 1\nname: acme-repo\nmode: enforce\nrules:\n  - {id: no-fetch, when: {kind: net_fetch}, then: blocked, reason: No fetch.}\n"
	h.write(repo, ".secruna/policy.yaml", text)
	clock := func() time.Time { return time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC) }
	ids, calls := 0, 0
	in := pipelineInputs{
		env: func(string) string { return "" }, version: "0.0.0-test", now: clock,
		newID: func() string { ids++; return fmt.Sprintf("evt_%026d", ids) },
	}
	store := state.TrustStore{Home: h.home, Now: clock, Log: func(context.Context, string, string, string) error { return nil }}
	run := func(want string, untrusted int) {
		t.Helper()
		calls++
		raw := fmt.Sprintf(`{"session_id":"acme","cwd":%q,"tool_name":"WebFetch","tool_input":{"url":"https://example.com/","prompt":"Read"},"tool_use_id":"call-%d"}`, repo, calls)
		out := runPipeline(t.Context(), Invocation{Client: "claude-code", Event: "PreToolUse", Home: h.home}, strings.NewReader(raw), in)
		if out.kind != "" || out.code != 0 {
			t.Fatalf("pipeline failed: %+v", out)
		}
		recs := pipelineRecords(t, h.home)
		last := recs[len(recs)-1]
		if last["type"] != "guard.decision" || last["decision"] != want {
			t.Fatalf("last decision: %+v; want %s", last, want)
		}
		if want == "blocked" && (last["rule_id"] != "repo/no-fetch" || !strings.Contains(out.stdout, `"deny"`)) {
			t.Fatalf("repository rule did not block: %+v, %+v", last, out)
		}
		if want == "auto" && out.stdout != "" {
			t.Fatalf("untrusted repository affected the answer: %+v", out)
		}
		count := 0
		for _, rec := range recs {
			if rec["type"] == state.EventUntrusted {
				count++
				life, ok := rec["lifecycle"].(map[string]any)
				if !ok || life["policy_sha256"] != state.Digest([]byte(text)) {
					t.Fatalf("untrusted event does not name the changed hash: %+v", rec)
				}
			}
		}
		if count != untrusted {
			t.Fatalf("guard.untrusted count %d, want %d", count, untrusted)
		}
	}
	trust := func() {
		t.Helper()
		if _, err := store.Trust(t.Context(), repo, "", []byte(text), state.TrustLint{}); err != nil {
			t.Fatal(err)
		}
	}
	run("auto", 0) // a fresh clone is inert
	trust()
	run("blocked", 0)
	text = strings.Replace(text, "No fetch.", "No fetch!", 1) // one byte changes the binding
	h.write(repo, ".secruna/policy.yaml", text)
	run("auto", 1)
	run("auto", 1) // a new tool call, not the decision deduplication path
	trust()
	run("blocked", 1)
	if _, err := store.Revoke(t.Context(), repo); err != nil {
		t.Fatal(err)
	}
	run("auto", 1)
	report, err := eventlog.Verify(t.Context(), h.home)
	if err != nil || !report.Intact() || report.Records != calls+1 {
		t.Fatalf("hook event chain: %+v, %v", report, err)
	}
	// This is also the chain mapping asserted for the CLI trust event writer.
	sum := sha256.Sum256([]byte(h.home))
	sum[6], sum[8] = (sum[6]&0x0f)|0x70, (sum[8]&0x3f)|0x80
	want := fmt.Sprintf("%x-%x-%x-%x-%x", sum[:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
	if got := pipelineRecords(t, h.home)[0]["chain_id"]; got != want {
		t.Fatalf("chain id %q, want %q", got, want)
	}
}
