// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package guard

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// recordedDir holds the payload keys observed from the real clients.
const recordedDir = "../../integration/clients/testdata/recorded"

// TestCorpusMatchesRecorded compares the payload templates with the payload keys observed from
// the real clients: this suite replays payloads, so a template that a client would not send
// proves nothing about that client.
func TestCorpusMatchesRecorded(t *testing.T) {
	for _, c := range clients() {
		t.Run(c.name, func(t *testing.T) {
			report(t, corpusProblems(recorded(t, c.name), templates(t, c.name)))
		})
	}
	for _, tc := range []struct {
		name   string
		damage func(shell map[string]any)
	}{
		{"member the client does not send", func(p map[string]any) { p["extra"] = "x" }},
		{"member missing", func(p map[string]any) { delete(p, "session_id") }},
		{"other tool", func(p map[string]any) { p["tool_name"] = "Other" }},
		{"other event", func(p map[string]any) { p["hook_event_name"] = "Other" }},
		{"other tool input", func(p map[string]any) { p["tool_input"] = map[string]any{"cmd": "x"} }},
	} {
		t.Run("negative-control "+tc.name, func(t *testing.T) {
			broken := recorded(t, "claude-code")
			shell, _ := broken["shell"].(map[string]any)
			tc.damage(shell)
			if p := corpusProblems(recorded(t, "claude-code"), broken); len(p) != 1 {
				t.Errorf("problems %q, want one", p)
			}
		})
	}
	t.Run("negative-control kind missing", func(t *testing.T) {
		if p := corpusProblems(recorded(t, "claude-code"), map[string]any{}); len(p) != 3 {
			t.Errorf("problems %q, want one for each of shell, read and mcp", p)
		}
	})
}

func recorded(t *testing.T, name string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(recordedDir, name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	delete(out, "source")
	return out
}

// corpusProblems requires each recorded kind in the corpus with the same event, tool and
// members; only MCP arguments, which the server defines, may have more. A template of a tool
// that was recorded under another kind has the members of that recording; one of a tool that
// was never recorded has the members of any recording of the client.
func corpusProblems(rec, corpus map[string]any) []string {
	var problems []string
	for _, kind := range slices.Sorted(maps.Keys(rec)) {
		want, _ := rec[kind].(map[string]any)
		got, _ := corpus[kind].(map[string]any)
		if got == nil {
			problems = append(problems, kind+": recorded, but not in the corpus")
			continue
		}
		wantInput, gotInput := members(want["tool_input"]), members(got["tool_input"])
		if kind == "mcp" {
			gotInput = slices.DeleteFunc(gotInput, func(k string) bool { return !slices.Contains(wantInput, k) })
		}
		if got["tool_name"] != want["tool_name"] || got["hook_event_name"] != want["hook_event_name"] || !slices.Equal(gotInput, wantInput) {
			problems = append(problems, kind+": event, tool or tool input differs from the recorded payload")
		}
	}
	for _, kind := range slices.Sorted(maps.Keys(corpus)) {
		got, _ := corpus[kind].(map[string]any)
		var same, others [][]string
		for k, v := range rec {
			r, _ := v.(map[string]any)
			if k == kind || r["tool_name"] == got["tool_name"] {
				same = append(same, members(r))
			} else {
				others = append(others, members(r))
			}
		}
		if len(same) == 0 {
			same = others
		}
		if !slices.ContainsFunc(same, func(m []string) bool { return slices.Equal(m, members(got)) }) {
			problems = append(problems, kind+": the payload members differ from the recorded ones")
		}
	}
	return problems
}

// members are the sorted member names of the object v.
func members(v any) []string {
	m, _ := v.(map[string]any)
	return slices.Sorted(maps.Keys(m))
}
