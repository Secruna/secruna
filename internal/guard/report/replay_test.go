// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/schema"
)

// replayRecord is a standard-detail enforce decision on a shell command.
func replayRecord(ts time.Time, dec, rule, summary string) schema.Event {
	e := shell(decision(ts, "claude-code", dec, rule, "enforce", true), "publish", "git", "push", summary)
	e.Detail = "standard"
	return e
}

// stubEvaluate turns every git push into blocked by rule draft/push and keeps the rest; a summary
// containing "broken" fails, one containing "truncated" is approximate.
func stubEvaluate(e schema.Event, s Standard) (Outcome, Outcome, bool, error) {
	old := Outcome{Decision: e.Decision, RuleID: e.RuleID}
	switch {
	case strings.Contains(s.Summary, "broken"):
		return Outcome{}, Outcome{}, false, errors.New("cannot rebuild")
	case strings.HasPrefix(s.Summary, "git push"):
		return old, Outcome{Decision: "blocked", RuleID: "draft/push"}, s.Truncated, nil
	}
	return old, old, false, nil
}

func TestStandardOf(t *testing.T) {
	ts := start().Add(time.Hour)
	minimal := replayRecord(ts, "ask", "r", "")
	minimal.Detail, minimal.Summary = "minimal", ""
	local := minimal
	yes, one, none := true, 1, 0
	local.Local = &schema.EventLocal{
		Level: "standard", Summary: "git push origin main", SummaryTruncated: &yes, CWD: ".",
		PathsAbs: &schema.PathsAbs{CWD: "/w/app", RepoRoot: "/w/app", Paths: []string{"/w/app/a.txt"}},
	}
	hashed := replayRecord(ts, "ask", "r", "git push")
	hashed.CWD, hashed.Repo, hashed.Paths = ".", &schema.Repo{Remote: "github.com/acme/app", Root: "."}, []string{"a.txt"}
	unresolved, unresolvedLocal, resolved := hashed, minimal, hashed
	unresolved.PathsUnresolved, resolved.PathsUnresolved = &one, &none
	unresolvedLocal.Local = &schema.EventLocal{Level: "standard", PathsUnresolved: &one}
	tests := []struct {
		name string
		e    schema.Event
		want Standard
		ok   bool
	}{
		{"minimal is not replayable", minimal, Standard{}, false},
		{"standard in local", local, Standard{Summary: "git push origin main", Truncated: true, CWD: "/w/app", RepoRoot: "/w/app", Paths: []string{"/w/app/a.txt"}}, true},
		{"standard hashed", hashed, Standard{Summary: "git push", CWD: ".", RepoRoot: ".", Paths: []string{"a.txt"}}, true},
		{"unresolved path hashed", unresolved, Standard{Summary: "git push", CWD: ".", RepoRoot: ".", Paths: []string{"a.txt"}, PathsUnresolved: true}, true},
		{"unresolved path in local", unresolvedLocal, Standard{PathsUnresolved: true}, true},
		{"no unresolved path", resolved, Standard{Summary: "git push", CWD: ".", RepoRoot: ".", Paths: []string{"a.txt"}}, true},
		{"absent detail is not replayable", func() schema.Event { e := hashed; e.Detail = ""; return e }(), Standard{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := StandardOf(tt.e)
			if ok != tt.ok {
				t.Fatalf("ok = %v, want %v", ok, tt.ok)
			}
			if diff := cmp.Diff(tt.want, got); ok && diff != "" {
				t.Errorf("Standard (-want +got):\n%s", diff)
			}
		})
	}
}

func TestReplayCounts(t *testing.T) {
	var events []schema.Event
	at := func(i int) time.Time { return start().Add(time.Duration(i) * time.Minute) }
	for i := range 8 {
		events = append(events, replayRecord(at(i), "ask", "publish-ask", "git push origin feature/b"+string(rune('0'+i))))
	}
	for i := range 3 {
		events = append(events, replayRecord(at(10+i), "auto", "default/local", "pnpm test"))
	}
	minimal := replayRecord(at(20), "ask", "publish-ask", "")
	minimal.Detail, minimal.Summary = "minimal", ""
	broken := replayRecord(at(21), "ask", "publish-ask", "broken thing")
	yes := true
	truncated := replayRecord(at(22), "ask", "publish-ask", "git push origin very-long")
	truncated.SummaryTruncated = &yes
	badTS := replayRecord(at(23), "ask", "publish-ask", "git push")
	badTS.TS = "yesterday"
	notDecision := replayRecord(at(24), "ask", "publish-ask", "git push")
	notDecision.Type = "guard.paused"
	outside := replayRecord(end().Add(time.Hour), "ask", "publish-ask", "git push")
	events = append(events, minimal, minimal, broken, truncated, badTS, notDecision, outside)

	r := Replay(events, 2, ReplayOptions{Since: start(), Until: end(), Basis: "new policy alone", Evaluate: stubEvaluate})
	got := r
	got.Groups = nil
	want := ReplayResult{
		Since: "2026-11-08", Until: "2026-11-22", Basis: "new policy alone",
		Decisions: 15, Replayed: 12, NotReplayable: 2, NotEvaluated: 1, Unreadable: 3, Changed: 9, Approximate: 1,
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("counts (-want +got):\n%s", diff)
	}
	if len(r.Groups) != 1 {
		t.Fatalf("groups = %+v, want one", r.Groups)
	}
	g := r.Groups[0]
	if g.Old != "ask" || g.New != "blocked" || g.Rule != "draft/push" || g.N != 9 || g.Approximate != 1 || len(g.Examples) != 5 {
		t.Errorf("group = %+v, want ask → blocked by draft/push, 9 changes, 1 approximate, 5 examples", g)
	}
	text := r.Text()
	for _, line := range []string{
		"not replayable (minimal detail) 2",
		"ask → blocked",
		"Totals: 12 replayed · 9 changed · 3 unchanged · 1 approximate · 2 not replayable (minimal detail) · 1 not evaluated · 3 unreadable",
	} {
		if !strings.Contains(text, line) {
			t.Errorf("text lacks %q:\n%s", line, text)
		}
	}
}

// TestReplayFailsClosed: a record that cannot be evaluated is never counted as unchanged, and
// with no evaluator nothing is replayed.
func TestReplayFailsClosed(t *testing.T) {
	events := []schema.Event{replayRecord(start().Add(time.Hour), "ask", "r", "git push")}
	r := Replay(events, 0, ReplayOptions{Since: start(), Until: end()})
	if r.Replayed != 0 || r.NotEvaluated != 1 || r.Changed != 0 {
		t.Errorf("no evaluator: %+v, want one record not evaluated", r)
	}
	r = Replay(events, 0, ReplayOptions{Since: start(), Until: end(), Evaluate: func(schema.Event, Standard) (Outcome, Outcome, bool, error) {
		return Outcome{}, Outcome{}, false, errors.New("x")
	}})
	if r.Replayed != 0 || r.NotEvaluated != 1 || !strings.Contains(r.Text(), "1 not evaluated") {
		t.Errorf("failing evaluator: %+v, want one record not evaluated", r)
	}
}

// TestReplayExamplesAreDisplayForm: example summaries are redacted and free of control characters.
func TestReplayExamplesAreDisplayForm(t *testing.T) {
	events := []schema.Event{replayRecord(start().Add(time.Hour), "ask", "r", "git push \x1b[31mred")}
	r := Replay(events, 0, ReplayOptions{Since: start(), Until: end(), Evaluate: stubEvaluate})
	if strings.ContainsRune(r.Text(), '\x1b') {
		t.Errorf("text carries a raw escape:\n%q", r.Text())
	}
}

// FuzzReplay: any log content gives a result whose counts add up, and never panics.
func FuzzReplay(f *testing.F) {
	f.Add([]byte(`{"type":"guard.decision","ts":"2026-11-09T12:00:00.000Z","detail":"standard","decision":"ask","summary":"git push"}` + "\n"))
	f.Add([]byte(`{"type":"guard.decision","ts":"2026-11-09T12:00:00.000Z","detail":"minimal","local":{"level":"full","paths_abs":{}}}` + "\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		events, unreadable := ParseLines(data)
		r := Replay(events, unreadable, ReplayOptions{Since: start(), Until: end(), Evaluate: stubEvaluate})
		if r.Replayed+r.NotReplayable+r.NotEvaluated != r.Decisions || r.Changed > r.Replayed {
			t.Fatalf("counts do not add up: %+v", r)
		}
		_ = r.Text()
	})
}
