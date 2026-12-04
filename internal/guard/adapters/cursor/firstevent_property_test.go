// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cursor

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	yaml "go.yaml.in/yaml/v3"
)

// companion builds the payload of the other permission event of the same call: the specific
// event of a preToolUse, or the preToolUse of a specific event. It reports false for a call
// that has only one permission event.
func companion(t *testing.T, event string, raw []byte) (string, []byte, bool) {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	out := map[string]any{}
	for _, k := range []string{"conversation_id", "generation_id", "cursor_version", "workspace_roots", "cwd"} {
		if v, ok := m[k]; ok {
			out[k] = v
		}
	}
	input, _ := m["tool_input"].(map[string]any)
	tool, _ := m["tool_name"].(string)
	var next string
	switch {
	case event == EventPreToolUse && tool == "Shell" && input["command"] != nil:
		next, out["command"] = EventBeforeShell, input["command"]
		if wd, ok := input["working_directory"]; ok {
			out["cwd"] = wd
		}
	case event == EventPreToolUse && tool == "Read":
		for _, k := range []string{"file_path", "target_file", "path"} {
			if v, ok := input[k]; ok {
				next, out["file_path"], out["content"] = EventBeforeReadFile, v, "x"
				break
			}
		}
	case event == EventPreToolUse && len(tool) > 4 && tool[:4] == "MCP:":
		doc, _ := json.Marshal(input)
		next, out["tool_name"], out["tool_input"] = EventBeforeMCP, tool[4:], string(doc)
	case event == EventBeforeShell:
		next, out["tool_name"] = EventPreToolUse, "Shell"
		out["tool_input"] = map[string]any{"command": m["command"], "working_directory": m["cwd"]}
	case event == EventBeforeReadFile:
		next, out["tool_name"], out["tool_input"] = EventPreToolUse, "Read", map[string]any{"file_path": m["file_path"]}
	case event == EventBeforeMCP:
		s, _ := m["tool_input"].(string)
		var args map[string]any
		if json.Unmarshal([]byte(s), &args) == nil && args != nil {
			next, out["tool_name"], out["tool_input"] = EventPreToolUse, "MCP:"+tool, args
		}
	}
	if next == "" {
		return "", nil, false
	}
	out["hook_event_name"] = next
	doc, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	return next, doc, true
}

// fired is one event of a call in a firing order, with the key its payload gives.
type fired struct {
	event string
	key   string
}

// firedOf decodes and normalises a payload once and keeps its call key.
func firedOf(t *testing.T, event string, payload []byte) fired {
	t.Helper()
	p, a := decodeAction(t, event, payload)
	return fired{event, CallKey(p, a)}
}

// scenario is a decision and the conditions of one simulated call.
type scenario struct {
	verdict  Verdict
	grant    bool // a local grant for the call exists
	native   bool // native ask is permitted on the specific event (§4.4)
	canDefer bool // rule 4 (a) and (b): a co-firing row and a native install
}

// simulate runs the events of one call through the first-event rule with one record store, as
// the hook does, and returns the permissions answered and whether a decision was logged.
func simulate(t *testing.T, order []fired, sc scenario) ([]string, bool) {
	t.Helper()
	store := map[string]Record{}
	grant := sc.grant
	var answers []string
	logged := false
	for _, f := range order {
		key := f.key
		var found *Record
		if rec, ok := store[key]; ok && key != "" {
			found = &rec
		}
		turn := Run(Call{
			Event: f.event, Found: found, CanDefer: sc.canDefer && f.event == EventPreToolUse,
			Evaluate: func() Verdict { return sc.verdict },
			Resolve: func(v Verdict) Resolved {
				switch {
				case v.Decision == "auto":
					return Resolved{Outcome: NoObjection}
				case v.Decision == "blocked":
					return Resolved{Outcome: Deny, RuleID: "org/r", Message: "Secruna Guard: BLOCKED"}
				case grant:
					grant = false
					return Resolved{Outcome: AllowByGrant, RuleID: "org/r"}
				case sc.native && v.Route == "self" && (f.event == EventBeforeShell || f.event == EventBeforeMCP):
					return Resolved{Outcome: AskNative, RuleID: "org/r", Message: "Secruna Guard: ask"}
				}
				return Resolved{Outcome: DenyGrantNeeded, RuleID: "org/r", DecisionID: "d_7K2M4Q", Message: "Secruna Guard: APPROVAL NEEDED"}
			},
			Replay: func(Record) string { return "Secruna Guard: replayed" },
		})
		if turn.Save != nil {
			store[key] = *turn.Save
		}
		logged = logged || turn.Log
		answers = append(answers, checkSchema(t, f.event, turn.Output))
	}
	return answers, logged
}

// TestNoSilentAllowWhicheverEventsFire: for every payload of the corpus that has a companion
// event, every firing order (preToolUse only, preToolUse then the specific event, the specific
// event then preToolUse, the specific event only) and every decision, no call whose decision
// is Ask or Blocked ends with every event answering allow while no decision was logged; a
// Blocked call is never allowed by any event (guard-runtime §4.2 rules 2 to 6; acceptance
// criterion 5). A deferral is simulated only where its co-firing row holds: the specific event
// follows preToolUse. preToolUse only is also an imported Claude Code registration.
func TestNoSilentAllowWhicheverEventsFire(t *testing.T) {
	t.Parallel()

	verdicts := []Verdict{{Decision: "auto"}, {Decision: "ask", Route: "self"}, {Decision: "ask", Route: "approvers:leads"}, {Decision: "blocked"}}
	payloads := corpus(t)
	calls := 0
	for _, name := range sortedKeys(payloads) {
		event, raw := eventOf(name), payloads[name]
		p, err := Decode(event, bytes.NewReader(raw))
		if err != nil || p.Handling != Evaluate {
			continue // the hook fails closed on a payload it cannot use
		}
		if _, err := p.Action(testEnv()); err != nil {
			continue
		}
		next, other, ok := companion(t, event, raw)
		if !ok {
			continue
		}
		pre, spec := firedOf(t, event, raw), firedOf(t, next, other)
		if event != EventPreToolUse {
			pre, spec = spec, pre
		}
		if pre.key == "" || pre.key != spec.key {
			t.Errorf("%s: preToolUse key %q, %s key %q; want one non-empty key for the call", name, pre.key, spec.event, spec.key)
		}
		orders := map[string][]fired{"pre": {pre}, "pre,specific": {pre, spec}, "specific,pre": {spec, pre}, "specific": {spec}}
		for orderName, order := range orders {
			for _, v := range verdicts {
				for mask := range 8 {
					sc := scenario{verdict: v, grant: mask&1 != 0, native: mask&2 != 0, canDefer: mask&4 != 0}
					if sc.canDefer && orderName != "pre,specific" {
						continue // a co-firing row states that the specific event follows preToolUse
					}
					answers, logged := simulate(t, order, sc)
					calls++
					allAllow := true
					for _, a := range answers {
						allAllow = allAllow && a == "allow"
					}
					if v.Decision != "auto" && allAllow && !logged {
						t.Errorf("%s, %s, %+v: silent allow %v", name, orderName, sc, answers)
					}
					for i, a := range answers {
						if v.Decision == "blocked" && a == "allow" {
							t.Errorf("%s, %s: blocked call allowed by event %d", name, orderName, i)
						}
					}
				}
			}
		}
	}
	if calls < 1000 {
		t.Errorf("only %d simulated calls", calls)
	}
	t.Logf("%d simulated calls", calls)
}

// TestWriteCallsDecideIndependently exercises separate calls sharing one path and generation.
// Every call must evaluate and log, including a retry after consuming a single-use grant.
func TestWriteCallsDecideIndependently(t *testing.T) {
	t.Parallel()

	write := `{"file_path":"/work/repo/a.txt","contents":"hello"}`
	tests := []struct {
		name, tool, input, decision string
		grant                       bool
	}{
		{"changed write blocked", "Write", `{"file_path":"/work/repo/a.txt","contents":"{{secret:github_token:1}}"}`, "blocked", false},
		{"delete blocked", "Delete", `{"file_path":"/work/repo/a.txt"}`, "blocked", false},
		{"changed write needs grant", "Write", `{"file_path":"/work/repo/a.txt","contents":"changed"}`, "ask", true},
		{"delete needs grant", "Delete", `{"file_path":"/work/repo/a.txt"}`, "ask", true},
		{"identical write needs new grant", "Write", write, "ask", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := map[string]Record{}
			grant := tt.grant
			for i := range 2 {
				tool, input, decision := "Write", write, "auto"
				if tt.grant {
					decision = "ask"
				}
				if i == 1 {
					tool, input, decision = tt.tool, tt.input, tt.decision
				}
				raw := []byte(`{"conversation_id":"c-1","generation_id":"g-1",` +
					`"cwd":"/work/repo","workspace_roots":["/work/repo"],"tool_name":"` + tool +
					`","tool_input":` + input + `}`)
				p, a := decodeAction(t, EventPreToolUse, raw)
				key := CallKey(p, a)
				var found *Record
				if rec, ok := store[key]; ok && key != "" {
					found = &rec
				}
				evaluated, resolved := 0, 0
				turn := Run(Call{
					Event: p.Event, Found: found,
					Evaluate: func() Verdict {
						evaluated++
						return Verdict{Decision: decision, Route: "self"}
					},
					Resolve: func(v Verdict) Resolved {
						resolved++
						switch v.Decision {
						case "auto":
							return Resolved{Outcome: NoObjection}
						case "blocked":
							return Resolved{Outcome: Deny}
						default:
							if grant {
								grant = false
								return Resolved{Outcome: AllowByGrant}
							}
							return Resolved{Outcome: DenyGrantNeeded}
						}
					},
				})
				if key != "" && turn.Save != nil {
					store[key] = *turn.Save
				}
				want := "allow"
				if i == 1 {
					want = "deny"
				}
				if got := checkSchema(t, p.Event, turn.Output); got != want {
					t.Errorf("call %d: permission %q, want %q", i, got, want)
				}
				if evaluated != 1 || resolved != 1 || !turn.Log || grant {
					t.Errorf("call %d: evaluated=%d resolved=%d logged=%v grant=%v", i, evaluated, resolved, turn.Log, grant)
				}
			}
		})
	}
}

// TestDeferrable: rule 4 needs a native install and a co-firing row whose surface, version
// range, tool kind, specific event and order all match; nothing else defers.
func TestDeferrable(t *testing.T) {
	t.Parallel()

	row := CofiringRow{Surface: "ide", Versions: ">=3.21.0, <3.22.0", ToolKind: "shell", SpecificEvent: EventBeforeShell, Order: OrderPreToolUseFirst}
	tests := []struct {
		name                   string
		row                    CofiringRow
		native                 bool
		surface, version, kind string
		want                   bool
	}{
		{"matching row", row, true, "ide", "3.21.18", "shell", true},
		{"space-separated range", CofiringRow{Surface: "ide", Versions: ">=3.21.0 <3.22.0", ToolKind: "shell", SpecificEvent: EventBeforeShell, Order: OrderPreToolUseFirst}, true, "ide", "3.21.0", "shell", true},
		{"surface any", CofiringRow{Surface: "any", Versions: "any", ToolKind: "shell", SpecificEvent: EventBeforeShell, Order: OrderPreToolUseFirst}, true, "", "", "shell", true},
		{"import only", row, false, "ide", "3.21.18", "shell", false},
		{"version above", row, true, "ide", "3.22.0", "shell", false},
		{"version below", row, true, "ide", "3.20.9", "shell", false},
		{"version unknown", row, true, "ide", "", "shell", false},
		{"version unparsable", row, true, "ide", "3.21.x", "shell", false},
		{"surface unknown", row, true, "", "3.21.18", "shell", false},
		{"other kind", row, true, "ide", "3.21.18", "mcp_call", false},
		{"kind without event", CofiringRow{Surface: "ide", Versions: "any", ToolKind: "file_write", SpecificEvent: EventBeforeShell, Order: OrderPreToolUseFirst}, true, "ide", "3.21.18", "file_write", false},
		{"other order", CofiringRow{Surface: "ide", Versions: "any", ToolKind: "shell", SpecificEvent: EventBeforeShell, Order: "specific_first"}, true, "ide", "3.21.18", "shell", false},
		{"bad range", CofiringRow{Surface: "ide", Versions: "~3", ToolKind: "shell", SpecificEvent: EventBeforeShell, Order: OrderPreToolUseFirst}, true, "ide", "3.21.18", "shell", false},
	}
	for _, tt := range tests {
		if got := Deferrable([]CofiringRow{tt.row}, tt.native, tt.surface, tt.version, tt.kind); got != tt.want {
			t.Errorf("%s: Deferrable = %v, want %v", tt.name, got, tt.want)
		}
	}
	if Deferrable(DefaultCofiring(), true, "ide", "3.21.18", "shell") {
		t.Error("the shipped table defers")
	}
}

// TestCofiringTableMatchesData: DefaultCofiring mirrors cursor_cofiring of
// internal/guard/adapters/nativeprompt.yaml, which this package cannot embed.
func TestCofiringTableMatchesData(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../nativeprompt.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cofiring []struct {
			Surface       string `yaml:"surface"`
			Versions      string `yaml:"versions"`
			ToolKind      string `yaml:"tool_kind"`
			SpecificEvent string `yaml:"specific_event"`
			Order         string `yaml:"order"`
		} `yaml:"cursor_cofiring"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var rows []CofiringRow
	for _, r := range doc.Cofiring {
		rows = append(rows, CofiringRow(r))
	}
	got := DefaultCofiring()
	if len(rows) != len(got) {
		t.Fatalf("nativeprompt.yaml has %d co-firing rows, DefaultCofiring %d", len(rows), len(got))
	}
	for i := range rows {
		if rows[i] != got[i] {
			t.Errorf("row %d: data %+v, code %+v", i, rows[i], got[i])
		}
	}
}

// TestReplay: a recorded decision is rendered by the later event without evaluation or log;
// a recorded ask_native, which only a specific event records and enforces, is allow on
// preToolUse; a deferred record is decided again; a fail-closed answer writes no record.
func TestReplay(t *testing.T) {
	t.Parallel()

	never := func() Verdict { t.Error("evaluated"); return Verdict{} }
	resolveDeny := func(Verdict) Resolved { return Resolved{Outcome: Deny, RuleID: "org/r", Message: "m"} }
	tests := []struct {
		name     string
		call     Call
		wantPerm string
		wantLog  bool
	}{
		{"deny replayed on preToolUse", Call{Event: EventPreToolUse, Found: &Record{Outcome: Deny}, Evaluate: never}, "deny", false},
		{"ask replayed on preToolUse", Call{Event: EventPreToolUse, Found: &Record{Outcome: AskNative}, Evaluate: never}, "allow", false},
		{"ask replayed on beforeShellExecution", Call{Event: EventBeforeShell, Found: &Record{Outcome: AskNative}, Evaluate: never}, "ask", false},
		{"unknown record fails closed", Call{Event: EventBeforeShell, Found: &Record{Outcome: "bogus"}, Evaluate: never}, "", false},
		{"deferred record decides", Call{Event: EventBeforeShell, Found: &Record{Deferred: true}, Evaluate: func() Verdict { return Verdict{Decision: "blocked"} }, Resolve: resolveDeny}, "deny", true},
		{"no defer for blocked", Call{Event: EventPreToolUse, CanDefer: true, Evaluate: func() Verdict { return Verdict{Decision: "blocked"} }, Resolve: resolveDeny}, "deny", true},
		{"no defer for approvers", Call{Event: EventPreToolUse, CanDefer: true, Evaluate: func() Verdict { return Verdict{Decision: "ask", Route: "approvers:x"} }, Resolve: resolveDeny}, "deny", true},
		{"no defer on specific event", Call{Event: EventBeforeShell, CanDefer: true, Evaluate: func() Verdict { return Verdict{Decision: "ask", Route: "self"} }, Resolve: resolveDeny}, "deny", true},
	}
	for _, tt := range tests {
		if tt.call.Replay == nil {
			tt.call.Replay = func(Record) string { return "m" }
		}
		turn := Run(tt.call)
		if got := checkSchema(t, tt.call.Event, turn.Output); got != tt.wantPerm || turn.Log != tt.wantLog {
			t.Errorf("%s: permission %q, log %v; want %q, %v", tt.name, got, turn.Log, tt.wantPerm, tt.wantLog)
		}
	}
	closed := Run(Call{
		Event: EventPreToolUse, Evaluate: func() Verdict { return Verdict{Decision: "auto"} },
		Resolve: func(Verdict) Resolved { return Resolved{Outcome: FailClosed} },
	})
	if closed.Save != nil || closed.Output.ExitCode != 2 {
		t.Errorf("fail_closed: record %+v, exit %d", closed.Save, closed.Output.ExitCode)
	}
}
