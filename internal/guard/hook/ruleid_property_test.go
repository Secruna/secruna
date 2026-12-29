// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"
)

// postEventOf is the post-execution event of a client for a payload of its permission event
// that carries the same call ("" when the client reports no outcome for that event).
func postEventOf(client, event string) string {
	switch {
	case client == "claude-code" && event == "PreToolUse", client == "codex" && event == "PreToolUse":
		return "PostToolUse"
	case client == "cursor" && event == "preToolUse":
		return "postToolUse"
	}
	return ""
}

// asPost turns a permission-event payload into the payload of the post-execution event of the
// same call.
func asPost(t *testing.T, raw []byte, event string) []byte {
	t.Helper()
	var p map[string]json.RawMessage
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	p["hook_event_name"], _ = json.Marshal(event)
	out, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestRuleIDOnEveryRecordProperty is NFR-0.11 for the event log: random policies in observe and
// enforce, times the whole payload corpus of all three clients, as the permission event and as
// the post-execution event of the same call. Every record the hook writes validates, and every
// guard.decision and guard.outcome names a rule (recordProblems). A permission event that is
// answered without a failure writes a decision, and a post-execution event writes one outcome,
// so a hook that logs nothing cannot pass vacuously.
func TestRuleIDOnEveryRecordProperty(t *testing.T) {
	corpus := loadPayloadCorpus(t)
	repo := observeRepo(t)
	n := checks(t)
	outcomes := 0
	for i := range n {
		r := rand.New(rand.NewPCG(uint64(i), 0x1d)) //nolint:gosec // G404: deterministic test generator, not a secret
		mode := pickOne(r, "observe", "enforce")
		policy := randomPolicy(r, mode)
		for j := i % len(corpus); j < len(corpus); j += n {
			p := corpus[j]
			runs := []corpusPayload{p}
			if post := postEventOf(p.client, p.event); post != "" {
				runs = append(runs, corpusPayload{name: p.name + "#" + post, client: p.client, event: post, raw: asPost(t, p.raw, post)})
			}
			for _, run := range runs {
				problems, decisions, outs, kind := ruleIDCase(t, run, policy, inRepo(t, run.raw, repo))
				isPost := run.event != p.event
				switch {
				case isPost && outs != 1:
					problems = append(problems, fmt.Sprintf("%d guard.outcome records, want 1", outs))
				case !isPost && kind == "" && decisions == 0:
					problems = append(problems, "no guard.decision record")
				}
				outcomes += outs
				for _, problem := range problems {
					t.Errorf("check %d (%s), payload %s: %s\npolicy:\n%s", i, mode, run.name, problem, policy)
				}
			}
		}
	}
	if outcomes == 0 {
		t.Fatal("no guard.outcome record was written: the property proves nothing about outcomes")
	}
}

// ruleIDCase runs the pipeline of this process once in a fresh home with policy and returns the
// record problems, the number of decision and outcome records and the failure answered.
func ruleIDCase(t *testing.T, p corpusPayload, policy string, raw []byte) ([]string, int, int, FailureKind) {
	t.Helper()
	h := &hookIOHome{t: t, home: privateDir(t)}
	h.write(h.home, "policy.yaml", policy)
	ids := 0
	inputs := pipelineInputs{
		env:     func(name string) string { return map[string]string{"SECRUNA_HOME": h.home}[name] },
		version: "0.0.0-test",
		now:     func() time.Time { return time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC) },
		newID:   func() string { ids++; return fmt.Sprintf("evt_%026d", ids) },
	}
	got := runPipeline(t.Context(), Invocation{Client: p.client, Event: p.event, Home: h.home}, bytes.NewReader(raw), inputs)
	records := h.records()
	return recordProblems(records), countType(records, "guard.decision"), countType(records, "guard.outcome"), got.kind
}
