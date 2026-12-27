// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/mcpid"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

// evaluated returns whether the engine blocks a in both session modes, on a day on which the
// exceptions of these tests are valid.
func evaluated(c *policy.Compiled, a action.Action) bool {
	for _, session := range []string{"interactive", "unattended"} {
		a.Session = schema.Session{Mode: session}
		if d := c.Evaluate(policy.Subject{Action: &a, Now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}); d.Decision != "blocked" || !d.Enforced {
			return false
		}
	}
	return true
}

func shellAction(program, sub string) action.Action {
	return action.Action{Kind: "shell", Shell: &schema.ActionShell{Class: "local", Segments: []schema.Segment{{Program: program, Subcommand: sub, Class: "local"}}}}
}

func mcpAction(server, identity, tool string) action.Action {
	return action.Action{Kind: "mcp_call", MCP: &schema.ActionMCP{Server: server, ServerIdentity: identity, Tool: tool}}
}

// overlapPolicy compiles policy texts and binds the result, so that the engine can confirm
// what the native settings deny.
func overlapPolicy(t *testing.T, docs map[policy.Layer]string) *policy.Compiled {
	t.Helper()
	sources, digests := []policy.Source{}, map[string]string{}
	for _, layer := range []policy.Layer{policy.LayerOrg, policy.LayerUser} {
		if docs[layer] == "" {
			continue
		}
		name := string(layer)
		doc, err := policy.Parse([]byte("version: 1\nname: acme\nmode: enforce\n"+docs[layer]), policy.Options{File: name, Layer: layer})
		if err != nil {
			t.Fatal(err)
		}
		sources, digests[name] = append(sources, policy.Source{Doc: doc}), policy.Digest([]byte(docs[layer]))
	}
	c, err := policy.Compile(policy.Merge(sources, policy.MergeOptions{}), policy.CompileOptions{Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Digests: digests})
	if err != nil {
		t.Fatal(err)
	}
	sets := linuxDevice(t)
	sets.Scopes = c.Scopes
	if err := c.Bind(sets); err != nil {
		t.Fatal(err)
	}
	return c
}

// TestNativeWithBuiltinLayer: the effective policy holds the built-in layer, whose ask rules
// are not final and lift no block. Its presence must not remove the native denies.
func TestNativeWithBuiltinLayer(t *testing.T) {
	const home, repo = "/Volumes/Work/Dev", "/Volumes/Work/Repo"
	_, o := claudeFixture(t, "baseline")
	p, err := Effective(EffectiveInputs{
		Host:    selfprotect.Host{OS: "darwin", Home: home, GuardHome: home + "/.secruna", Binary: []string{o.BinaryPath}},
		Docs:    []policy.Input{{Data: []byte("version: 1\nname: acme\nmode: enforce\nrules:\n  - {id: deny, when: {kind: shell, program: acme, subcommand: remove}, then: blocked, reason: Local rule.}\n"), File: "acme", Layer: policy.LayerUser}},
		Today:   "2026-11-28",
		Options: policy.CompileOptions{Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Bind(action.PathContext{OS: "darwin", Home: home, Cwd: repo}, []string{repo}); err != nil {
		t.Fatal(err)
	}
	if !evaluated(p.Compiled, shellAction("acme", "remove")) {
		t.Fatal("the engine does not block the command")
	}
	rules := p.Compiled.Layers[0].Rules
	introspect := slices.IndexFunc(rules, func(r policy.CompiledRule) bool { return r.ID == "builtin/"+selfprotect.RuleIntrospect })
	if introspect < 0 || rules[introspect].Final {
		t.Fatal("the built-in ask rule is absent or final")
	}
	for _, tc := range []struct {
		name          string
		mode          policy.Mode
		final, native bool
	}{
		{"as compiled", rules[introspect].Mode, false, true},
		{"enforce", policy.ModeEnforce, false, true},
		// The engine gives built-in rules the policy mode, whatever their layer says.
		{"final", policy.ModeObserve, true, false},
	} {
		rules[introspect].Mode, rules[introspect].Final = tc.mode, tc.final
		plan, err := ClaudeCode(p.Compiled, o)
		if err != nil {
			t.Fatal(err)
		}
		if got := slices.Contains(nativeDenies(t, plan), "Bash(acme remove)"); got != tc.native {
			t.Errorf("%s: native deny written = %v, want %v: %v", tc.name, got, tc.native, plan.Notes)
		}
	}
}

// TestNativeShadowKinds: a final permit of a higher layer lifts a block only if both can
// match one action. Different kinds never do; a path deny may also stop shell commands in the
// client, so a final shell permit keeps it in the hook.
func TestNativeShadowKinds(t *testing.T) {
	const shell, file = "{kind: shell, program: acme}", "{kind: file_write, path_in: acme}"
	for _, tc := range []struct {
		deny, permit string
		native       bool
	}{
		{shell, "{kind: net_fetch}", true},
		{shell, "{kind: [net_fetch, file_read]}", true},
		{shell, "{kind: shell, program: other}", false},
		{shell, "{kind: [net_fetch, shell]}", false},
		{shell, "{tags: [destructive]}", false},
		{file, "{kind: net_fetch}", true},
		{file, "{kind: file_write, path_in: other}", false},
		{file, "{kind: shell, program: tee}", false},
	} {
		t.Run(tc.deny+"/"+tc.permit, func(t *testing.T) {
			c := overlapPolicy(t, map[policy.Layer]string{
				policy.LayerOrg:  "scopes: {other: [/srv/other/**]}\nrules:\n  - {id: permit, when: " + tc.permit + ", then: auto, final: true, reason: Organisation rule.}\n",
				policy.LayerUser: "scopes: {acme: [/srv/acme/**]}\nrules:\n  - {id: deny, when: " + tc.deny + ", then: blocked, reason: Local rule.}\n",
			})
			_, o := claudeFixture(t, "baseline")
			p, err := ClaudeCode(c, o)
			if err != nil {
				t.Fatal(err)
			}
			denies := nativeDenies(t, p)
			if got := slices.Contains(denies, "Bash(acme)") || slices.Contains(denies, "Edit(//srv/acme/**)"); got != tc.native {
				t.Fatal("native deny written:", got, p.Notes)
			}
			probe := shellAction("acme", "")
			if tc.deny == file {
				probe = action.Action{Kind: "file_write", Paths: []schema.PathRef{{Path: "/srv/acme/x", Op: "write"}}}
			}
			if tc.native && !evaluated(c, probe) {
				t.Fatal("native deny disagrees with the engine")
			}
		})
	}
	// A matcher that does not parse proves nothing.
	c, o := claudeFixture(t, "baseline")
	c.Layers[0].Rules = []policy.CompiledRule{{ID: "user/deny", When: json.RawMessage(`{"kind":"shell","program":"acme"}`), Then: policy.CompiledThen{Decision: policy.DecisionBlocked}, Mode: policy.ModeEnforce}}
	c.Layers = append([]policy.CompiledLayer{{Layer: policy.LayerOrg, Rules: []policy.CompiledRule{{ID: "org/permit", When: json.RawMessage(`{`), Then: policy.CompiledThen{Decision: policy.DecisionAuto}, Mode: policy.ModeEnforce, Final: true}}}}, c.Layers...)
	p, err := ClaudeCode(c, o)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(nativeDenies(t, p), "Bash(acme)") {
		t.Fatal("an unreadable final permit does not keep the block in the hook")
	}
}

// TestMCPNativeOverlapProperty generates the tools of one server with a rule or an exception
// that may permit its calls. The engine must block every call that a native entry denies, and
// a wildcard deny is left out only for a weaker exact tool that it matches.
func TestMCPNativeOverlapProperty(t *testing.T) {
	r := rand.New(rand.NewPCG(243, 2)) //nolint:gosec // G404: fixed-seed property generation, never security randomness.
	entry := mcpid.Entry{URL: "https://example.com/mcp"}
	id, err := mcpid.LaunchID(entry, mcpid.Context{})
	if err != nil {
		t.Fatal(err)
	}
	_, o := claudeFixture(t, "baseline")
	o.Servers = []ClaudeMCPServer{{Name: "acme", Entry: entry}}
	keys := []string{"read", "delete_*", "delete_one", "*_one", "*", "de*", "drop?"}
	// The tools that each key without "?" matches, stated here and not computed.
	matches := map[string][]string{
		"read": {"read"}, "delete_one": {"delete_one"}, "delete_*": {"delete_one", "delete_two"},
		"*_one": {"delete_one", "add_one"}, "*": {"read", "delete_one", "delete_two", "add_one", "drop1"}, "de*": {"delete_one", "delete_two"},
	}
	seen := map[string]int{}
	for i := range 400 {
		decisions, tools := map[string]string{}, []string{}
		for _, key := range keys {
			if r.IntN(3) == 0 {
				decisions[key] = []string{"auto", "ask", "blocked", "blocked"}[r.IntN(4)]
				tools = append(tools, fmt.Sprintf("%q: %s", key, decisions[key]))
			}
		}
		def, unlisted, permit := []string{"auto", "blocked", "blocked"}[r.IntN(3)], []string{"ask", "blocked"}[r.IntN(2)], r.IntN(4)
		user := fmt.Sprintf("mcp:\n  unlisted: %s\n  servers:\n    acme: {identity: %q, default: %s, tools: {%s}}\n", unlisted, id.ID, def, strings.Join(tools, ", "))
		docs := map[policy.Layer]string{policy.LayerUser: user}
		switch permit { // 0 none, 1 non-final rule, 2 final rule of a higher layer, 3 exception
		case 1:
			docs[policy.LayerUser] += "rules:\n  - {id: permit, when: {kind: mcp_call, mcp: {server: acme}}, then: auto, reason: Local rule.}\n"
		case 2:
			docs[policy.LayerOrg] = "rules:\n  - {id: permit, when: {kind: mcp_call, mcp: {server: acme}}, then: auto, final: true, reason: Organisation rule.}\n"
		case 3:
			docs[policy.LayerOrg] = "rules:\n  - {id: ask, when: {kind: mcp_call, mcp: {server: acme}}, then: ask, relaxable_by: [user], reason: Organisation rule.}\n"
			docs[policy.LayerUser] += "exceptions:\n  - {id: permit, relaxes: ask, when: {kind: mcp_call, mcp: {server: acme}}, then: auto, reason: Local exception., granted_at: 2026-11-01, expires: 2027-01-01}\n"
		}
		c := overlapPolicy(t, docs)
		p, err := ClaudeCode(c, o)
		if err != nil {
			t.Fatal(err)
		}
		denies := nativeDenies(t, p)
		for _, d := range denies {
			key, ok := strings.CutPrefix(d, "mcp__acme__")
			if !ok {
				continue
			}
			seen["tool"]++
			for _, tool := range matches[key] {
				if !evaluated(c, mcpAction("acme", id.ID, tool)) {
					t.Fatalf("case %d (permit %d): %s denies %s, which the engine permits\n%s", i, permit, d, tool, user)
				}
			}
		}
		if hasClaude(p, "deniedMcpServers") {
			seen["server"]++
			for _, tool := range matches["*"] {
				if !evaluated(c, mcpAction("acme", id.ID, tool)) {
					t.Fatalf("case %d (permit %d): the server deny stops %s, which the engine permits\n%s", i, permit, tool, user)
				}
			}
		}
		if permit != 0 && hasClaude(p, "allowedMcpServers") {
			t.Fatalf("case %d (permit %d): the allowlist ignores a permit", i, permit)
		}
		if permit == 2 {
			continue
		}
		for key, d := range decisions {
			weaker := func(name string) bool {
				return decisions[name] != "" && decisions[name] != "blocked" && slices.Contains(matches[key], name)
			}
			shadowed := strings.Contains(key, "*") && (weaker("read") || weaker("delete_one"))
			want := d == "blocked" && key != "drop?" && !shadowed
			if got := slices.Contains(denies, "mcp__acme__"+key); got != want {
				t.Fatalf("case %d (permit %d): deny of %s written = %v, want %v\n%s", i, permit, key, got, want, user)
			}
		}
	}
	if seen["tool"] < 50 || seen["server"] < 50 {
		t.Fatal("generator does not reach both outcomes", seen)
	}
}

// TestMCPPermitUnsetMode: a rule without a mode enforces, so its permit counts.
func TestMCPPermitUnsetMode(t *testing.T) {
	for mode, allowlist := range map[policy.Mode]bool{"": false, policy.ModeEnforce: false, policy.ModeObserve: true} {
		c, o := claudeFixture(t, "strict")
		c.Layers[0].Rules = append(c.Layers[0].Rules, policy.CompiledRule{ID: "user/permit", When: json.RawMessage(`{"kind":"mcp_call"}`), Then: policy.CompiledThen{Decision: policy.DecisionAuto}, Mode: mode})
		p, err := ClaudeCode(c, o)
		if err != nil {
			t.Fatal(err)
		}
		if hasClaude(p, "allowedMcpServers") != allowlist {
			t.Errorf("mode %q: allowlist written = %v, want %v", mode, !allowlist, allowlist)
		}
	}
}

// TestClaudeWindowsUNC: a network path needs a server and a share. Its native pattern follows
// the POSIX form without a check on a real client, which the plan states.
func TestClaudeWindowsUNC(t *testing.T) {
	const note = "network paths are written as ///server/share patterns; not verified on a real client, the hook decides the same paths"
	for p, want := range map[string]bool{
		`\\files\home`: true, `\\files\home\alice`: true, `\\`: false, `\\files`: false, `\\files\`: false, `\\\home`: false, `\\files\\alice`: false,
	} {
		if AbsoluteRoot("windows", p) != want {
			t.Errorf("AbsoluteRoot(%q) = %v, want %v", p, !want, want)
		}
	}
	for _, scope := range []string{`\\files\acme\db\**`, `C:\acme\db\**`} {
		c, o := claudeFixture(t, "baseline")
		o.OS, o.UserHome, o.StateHome, o.BinaryPath = "windows", `\\files\home\alice`, `\\files\home\alice\.secruna`, `\\files\apps\secruna.exe`
		c.Scopes["acme"] = []string{scope}
		c.Layers[0].Rules = []policy.CompiledRule{{ID: "user/path", When: json.RawMessage(`{"kind":["file_write"],"path_in":["acme"]}`), Then: policy.CompiledThen{Decision: policy.DecisionBlocked}, Mode: policy.ModeEnforce}}
		p, err := ClaudeCode(c, o)
		if err != nil {
			t.Fatal(err)
		}
		if want := `\\files\home\alice\.claude\settings.json`; p.Path != want {
			t.Fatalf("path = %s, want %s", p.Path, want)
		}
		unc := strings.HasPrefix(scope, `\\`)
		if got := slices.Contains(nativeDenies(t, p), "Edit(///files/acme/db/**)"); got != unc {
			t.Fatal("network path deny written:", got)
		}
		if got := slices.Contains(p.Notes, policy.CompileNote{RuleID: "claude_unc_paths_unverified", Client: claudeClient, Note: note}); got != unc {
			t.Fatal("network path note present:", got, p.Notes)
		}
	}
}
