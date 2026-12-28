// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cursor

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"testing"

	yaml "go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/pkg/action"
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
	event    string
	key      string
	p        Payload
	a        action.Action
	canDefer bool // Deferrable in the world of the order
	followed bool // Followed in the world of the order
}

// firedOf decodes and normalises a payload once and keeps its call key.
func firedOf(t *testing.T, event string, payload []byte) fired {
	t.Helper()
	p, a := decodeAction(t, event, payload)
	return fired{event: event, key: CallKey(p, a), p: p, a: a}
}

// world is an installation and a client: the events Guard registers and whether the client
// fires the specific event of a kind after preToolUse.
type world struct {
	name       string
	native     bool     // the manifest has a native Cursor install
	registered []string // the events that install registers
	cofires    bool     // the client build is one the co-firing rows list
}

// worlds are an import-only installation, a complete native install and native installs that
// lack one specific event, each on a client that the co-firing rows list and on another one.
func worlds() []world {
	out := []world{{"shipped", true, permissionEvents(), false}}
	for _, cofires := range []bool{false, true} {
		out = append(out,
			world{"import only", false, nil, cofires},
			world{"native", true, permissionEvents(), cofires})
		for _, missing := range []string{EventBeforeShell, EventBeforeMCP, EventBeforeReadFile} {
			registered := slices.DeleteFunc(permissionEvents(), func(e string) bool { return e == missing })
			out = append(out, world{"native without " + missing, true, registered, cofires})
		}
	}
	return out
}

// rows are co-firing rows for every kind that has a specific event; they list the client
// version of the corpus only when the client of the world co-fires.
func (w world) rows() []CofiringRow {
	if w.name == "shipped" {
		return DefaultCofiring()
	}
	versions := ">=3.22.0"
	if w.cofires {
		versions = ">=3.21.0, <3.22.0"
	}
	var rows []CofiringRow
	for _, r := range [][2]string{{"shell", EventBeforeShell}, {"mcp_call", EventBeforeMCP}, {"file_read", EventBeforeReadFile}} {
		rows = append(rows, CofiringRow{Surface: "any", Versions: versions, ToolKind: r[0], SpecificEvent: r[1], Order: OrderPreToolUseFirst})
	}
	return rows
}

// orders returns the sequences of events that Guard can receive in the world for one call. spec
// is nil for a call that has no specific event. An event that is not registered never reaches
// Guard; on a client that co-fires, a registered specific event always follows preToolUse.
// preToolUse twice is a native and an imported registration of the same call (rule 6).
func (w world) orders(pre fired, spec *fired) map[string][]fired {
	pre.canDefer = Deferrable(w.rows(), w.native, "", pre.p.CursorVersion, pre.a.Kind)
	pre.followed = Followed(w.registered, pre.p, pre.a)
	if spec == nil || !slices.Contains(w.registered, spec.event) {
		return map[string][]fired{"pre": {pre}, "pre,pre": {pre, pre}}
	}
	if w.cofires {
		return map[string][]fired{"pre,specific": {pre, *spec}, "pre,pre,specific": {pre, pre, *spec}}
	}
	return map[string][]fired{
		"pre": {pre}, "pre,pre": {pre, pre}, "pre,specific": {pre, *spec}, "specific,pre": {*spec, pre}, "specific": {*spec},
	}
}

// scenario is a decision and the conditions of one simulated call.
type scenario struct {
	verdict    Verdict
	preVerdict *Verdict // the verdict on preToolUse when it differs (an MCP call without its server)
	grant      bool     // a local grant for the call exists
	native     bool     // native ask is permitted on the specific event (§4.4)
	askAny     bool     // a faulty resolver: native ask on every event, preToolUse and beforeReadFile too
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
			Event: f.event, Found: found, CanDefer: f.canDefer, Followed: f.followed,
			Evaluate: func() Verdict {
				if sc.preVerdict != nil && f.event == EventPreToolUse {
					return *sc.preVerdict
				}
				return sc.verdict
			},
			Resolve: func(v Verdict) Resolved {
				switch {
				case v.Decision == "auto":
					return Resolved{Outcome: NoObjection}
				case v.Decision == "blocked":
					return Resolved{Outcome: Deny, RuleID: "org/r", Message: "Secruna Guard: BLOCKED"}
				case grant:
					grant = false
					return Resolved{Outcome: AllowByGrant, RuleID: "org/r"}
				case sc.native && v.Route == "self" && (sc.askAny || f.event == EventBeforeShell || f.event == EventBeforeMCP):
					return Resolved{Outcome: AskNative, RuleID: "org/r", Message: "Secruna Guard: ask"}
				}
				return Resolved{Outcome: DenyGrantNeeded, RuleID: "org/r", DecisionID: "d_7K2M4Q", Message: "Secruna Guard: APPROVAL NEEDED"}
			},
			Replay: func(Record) string { return "Secruna Guard: replayed" },
		})
		if turn.Save != nil && key != "" {
			store[key] = *turn.Save
		}
		logged = logged || turn.Log
		answers = append(answers, checkSchema(t, f.event, turn.Output))
	}
	return answers, logged
}

// TestNoSilentAllowWhicheverEventsFire: for every payload of the corpus, every world, every
// sequence of events Guard can receive there and every decision, no call whose decision is Ask
// or Blocked ends with every event answering allow while no decision was logged; a Blocked call
// is never allowed by any event (guard-runtime §4.2 rules 2 to 6; acceptance criterion 5).
// Whether preToolUse may defer follows from the payload, the rows and the registered events, so
// a call that no specific event follows (Write, Grep, WebFetch and the rest) shows a deferral as
// a silent allow. Once an event of a call answers deny, no later event of it answers allow, even
// when the resolver wrongly returns a native ask on an event that cannot ask. A payload that
// cannot be used, those of refusedPayloads and unnormalisedPayloads, is answered by fail_closed.
func TestNoSilentAllowWhicheverEventsFire(t *testing.T) {
	t.Parallel()

	verdicts := []Verdict{{Decision: "auto"}, {Decision: "ask", Route: "self"}, {Decision: "ask", Route: "approvers:leads"}, {Decision: "blocked"}}
	refused, unnormalised := refusedPayloads(), unnormalisedPayloads()
	payloads := corpus(t)
	calls, alone := 0, 0
	deferred := map[string]bool{}
	soloTools := map[string]bool{}
	refusedCount := 0
	for _, name := range sortedKeys(payloads) {
		event, raw := eventOf(name), payloads[name]
		p, err := Decode(event, bytes.NewReader(raw))
		if (err != nil) != refused[name] {
			t.Errorf("%s: Decode error %v; expected to fail: %v", name, err, refused[name])
		}
		if err == nil {
			if _, err = p.Action(testEnv()); (err != nil) != unnormalised[name] {
				t.Errorf("%s: Action error %v; expected to fail: %v", name, err, unnormalised[name])
			}
		}
		if err != nil {
			refusedCount++
			if got := checkSchema(t, event, Render(event, FailClosed, "")); got != "" {
				t.Errorf("%s: a payload that cannot be used is answered %q", name, got)
			}
			continue
		}
		pre := firedOf(t, event, raw)
		var spec *fired
		if next, other, ok := companion(t, event, raw); ok {
			second := firedOf(t, next, other)
			spec = &second
			if event != EventPreToolUse {
				pre, second = second, pre
			}
			if pre.key == "" || pre.key != spec.key {
				t.Errorf("%s: preToolUse key %q, %s key %q; want one non-empty key for the call", name, pre.key, spec.event, spec.key)
			}
		} else {
			alone++
			soloTools[pre.p.ToolName] = true
		}
		if pre.event != EventPreToolUse {
			t.Errorf("%s: no preToolUse payload for the call", name)
			continue
		}
		for _, w := range worlds() {
			for orderName, order := range w.orders(pre, spec) {
				for _, f := range order {
					if f.event != EventPreToolUse {
						continue
					}
					// Check eligibility independently of Followed: the registration guard
					// must not hide a co-firing match for an unrelated tool kind.
					wantDefer := w.native && w.cofires && pre.p.CursorVersion == "3.21.18" &&
						slices.Contains([]string{"shell", "mcp_call", "file_read"}, pre.a.Kind)
					if f.canDefer != wantDefer {
						t.Fatalf("%s, %s: CanDefer=%v, want %v", name, w.name, f.canDefer, wantDefer)
					}
				}
				if order[0].canDefer && order[0].followed {
					deferred[order[0].a.Kind] = true
				}
				for _, v := range verdicts {
					for mask := range 8 {
						sc := scenario{verdict: v, grant: mask&1 != 0, native: mask&2 != 0, askAny: mask&4 != 0}
						answers, logged := simulate(t, order, sc)
						calls++
						allAllow := true
						for _, a := range answers {
							allAllow = allAllow && a == "allow"
						}
						if v.Decision != "auto" && allAllow && !logged {
							t.Errorf("%s, %s, cofires %v, %s, %+v: silent allow %v", name, w.name, w.cofires, orderName, sc, answers)
						}
						for i, a := range answers {
							if v.Decision == "blocked" && a == "allow" {
								t.Errorf("%s, %s, %s: blocked call allowed by event %d", name, w.name, orderName, i)
							}
							if i > 0 && answers[i-1] == "deny" && a != "deny" {
								t.Errorf("%s, %s, %s, %+v: event %d answers %q after a deny %v", name, w.name, orderName, sc, i, a, answers)
							}
						}
					}
				}
			}
		}
		if spec != nil && spec.event == EventBeforeMCP {
			// preToolUse names no MCP server: an allow decided there is decided again by
			// beforeMCPExecution, which knows the server (guard-classification §3.2).
			for _, v := range verdicts[1:] {
				answers, _ := simulate(t, []fired{pre, *spec}, scenario{verdict: v, preVerdict: &verdicts[0]})
				if answers[0] != "allow" || answers[1] == "allow" {
					t.Errorf("%s: preToolUse auto, beforeMCPExecution %+v: answers %v, want allow then not allow", name, v, answers)
				}
			}
		}
	}
	if calls < 1000 || alone == 0 {
		t.Errorf("only %d simulated calls, %d payloads without a specific event", calls, alone)
	}
	if refusedCount != len(refused)+len(unnormalised) {
		t.Errorf("checked %d refused payloads, want %d", refusedCount, len(refused)+len(unnormalised))
	}
	for _, tool := range []string{"Write", "Delete", "Grep", "Task", "WebFetch", "WebSearch", "Glob", "AcmeFutureTool", "MCP:"} {
		if !soloTools[tool] {
			t.Errorf("no single-event %s call was exercised", tool)
		}
	}
	for _, kind := range []string{"shell", "mcp_call", "file_read"} {
		if !deferred[kind] {
			t.Errorf("no %s call was deferred: the property says nothing about a deferral", kind)
		}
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

// TestFollowed: rule 4 (a) holds only for a preToolUse call whose specific event is registered
// and has the key of the call; a deferral without it is an allow that nothing decides.
func TestFollowed(t *testing.T) {
	t.Parallel()

	all := permissionEvents()
	shell, read, mcp := preToolUse("Shell", `{"command":"ls"}`), preToolUse("Read", `{"file_path":"a"}`), preToolUse("MCP:search", `{"q":"x"}`)
	tests := []struct {
		name, event, stdin string
		registered         []string
		want               bool
	}{
		{"shell", EventPreToolUse, shell, all, true},
		{"read", EventPreToolUse, read, all, true},
		{"MCP", EventPreToolUse, mcp, all, true},
		{"import only", EventPreToolUse, shell, nil, false},
		{"shell without its event", EventPreToolUse, shell, []string{EventPreToolUse, EventBeforeMCP, EventBeforeReadFile}, false},
		{"read without its event", EventPreToolUse, read, []string{EventPreToolUse, EventBeforeShell, EventBeforeMCP}, false},
		{"MCP without its event", EventPreToolUse, mcp, []string{EventPreToolUse, EventBeforeShell, EventBeforeReadFile}, false},
		{"Grep is a file_read without a specific event", EventPreToolUse, preToolUse("Grep", `{"pattern":"x","path":"a"}`), all, false},
		{"Read without a path", EventPreToolUse, preToolUse("Read", `{"limit":1}`), all, false},
		{"Write", EventPreToolUse, preToolUse("Write", `{"file_path":"a"}`), all, false},
		{"unknown tool", EventPreToolUse, preToolUse("Other", `{}`), all, false},
		{"unknown conversation", EventPreToolUse, `{"workspace_roots":["/w"],"tool_name":"Shell","tool_input":{"command":"ls"}}`, all, false},
		{"the specific event itself", EventBeforeShell, `{"conversation_id":"c","generation_id":"g","cwd":"/w","command":"ls"}`, all, false},
	}
	for _, tt := range tests {
		p, a := decodeAction(t, tt.event, []byte(tt.stdin))
		if got := Followed(tt.registered, p, a); got != tt.want {
			t.Errorf("%s: Followed = %v, want %v", tt.name, got, tt.want)
		}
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
		{"no defer without the specific event", Call{Event: EventPreToolUse, CanDefer: true, Evaluate: func() Verdict { return Verdict{Decision: "ask", Route: "self"} }, Resolve: resolveDeny}, "deny", true},
		{"no defer without a co-firing row", Call{Event: EventPreToolUse, Followed: true, Evaluate: func() Verdict { return Verdict{Decision: "ask", Route: "self"} }, Resolve: resolveDeny}, "deny", true},
		{"no defer for blocked", Call{Event: EventPreToolUse, CanDefer: true, Followed: true, Evaluate: func() Verdict { return Verdict{Decision: "blocked"} }, Resolve: resolveDeny}, "deny", true},
		{"no defer for approvers", Call{Event: EventPreToolUse, CanDefer: true, Followed: true, Evaluate: func() Verdict { return Verdict{Decision: "ask", Route: "approvers:x"} }, Resolve: resolveDeny}, "deny", true},
		{"no defer on specific event", Call{Event: EventBeforeShell, CanDefer: true, Followed: true, Evaluate: func() Verdict { return Verdict{Decision: "ask", Route: "self"} }, Resolve: resolveDeny}, "deny", true},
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

	// The record holds what the event answered: an ask_native that an event cannot ask is
	// stored as the deny it was rendered as, so no later event replays it as allow.
	for _, event := range []string{EventPreToolUse, EventBeforeReadFile} {
		first := Run(Call{
			Event: event, Evaluate: func() Verdict { return Verdict{Decision: "ask", Route: "self"} },
			Resolve: func(Verdict) Resolved { return Resolved{Outcome: AskNative, RuleID: "org/r", Message: "m"} },
		})
		if first.Save == nil || first.Save.Outcome != Deny {
			t.Fatalf("%s: ask_native rendered as deny stored as %+v, want deny", event, first.Save)
		}
		later := Run(Call{Event: EventPreToolUse, Found: first.Save, Evaluate: never, Replay: func(Record) string { return "m" }})
		if got := checkSchema(t, EventPreToolUse, later.Output); got != "deny" {
			t.Errorf("%s then preToolUse: %q, want deny", event, got)
		}
	}

	// A preToolUse MCP decision has no server: beforeMCPExecution decides an allow again with
	// the server; a deny, a grant and every other kind's record are replayed as before.
	blocked := func() Verdict { return Verdict{Decision: "blocked"} }
	again := []struct {
		name  string
		event string
		rec   Record
		perm  string
		log   bool
	}{
		{"auto on preToolUse, MCP", EventBeforeMCP, Record{Outcome: NoObjection, Event: EventPreToolUse}, "deny", true},
		{"pre_approve on preToolUse, MCP", EventBeforeMCP, Record{Outcome: PreApprove, Event: EventPreToolUse}, "deny", true},
		{"deny on preToolUse, MCP", EventBeforeMCP, Record{Outcome: Deny, Event: EventPreToolUse}, "deny", false},
		{"grant on preToolUse, MCP", EventBeforeMCP, Record{Outcome: AllowByGrant, Event: EventPreToolUse}, "allow", false},
		{"auto on beforeMCPExecution, MCP", EventBeforeMCP, Record{Outcome: NoObjection, Event: EventBeforeMCP}, "allow", false},
		{"auto on preToolUse, shell", EventBeforeShell, Record{Outcome: NoObjection, Event: EventPreToolUse}, "allow", false},
	}
	for _, tt := range again {
		evaluate := never
		if tt.log {
			evaluate = blocked
		}
		turn := Run(Call{Event: tt.event, Found: &tt.rec, Evaluate: evaluate, Resolve: resolveDeny, Replay: func(Record) string { return "m" }})
		if got := checkSchema(t, tt.event, turn.Output); got != tt.perm || turn.Log != tt.log {
			t.Errorf("%s: permission %q, log %v; want %q, %v", tt.name, got, turn.Log, tt.perm, tt.log)
		}
	}
}
