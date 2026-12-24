// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

func nativeDenies(t *testing.T, p ClaudePlan) []string {
	t.Helper()
	for _, e := range p.Elements {
		if strings.Join(e.Path, ".") == "permissions.deny" {
			var a []string
			if err := json.Unmarshal(e.Value, &a); err != nil {
				t.Fatal(err)
			}
			return a
		}
	}
	return nil
}

// TestNativeClaudeProperty generates one shell or path rule and varies its mode, decision,
// session condition and placement, the rules of a higher layer (final or not, enforce or
// observe, permit or block), permits of the same layer (base and unattended), and the ways a
// rule can be relaxed. A native deny must be blocked in every session mode: the engine
// confirms every deny of a case the compiler sees as written.
func TestNativeClaudeProperty(t *testing.T) {
	r := rand.New(rand.NewPCG(243, 1)) //nolint:gosec // G404: fixed-seed property generation, never security randomness.
	_, o := claudeFixture(t, "baseline")
	o.Scope = "project"
	seen := map[bool]int{}
	for i := range 1500 {
		// Weighted towards enforce and blocked so that both outcomes are frequent.
		mode := []policy.Mode{policy.ModeObserve, policy.ModeEnforce, policy.ModeEnforce, policy.ModeEnforce}[r.IntN(4)]
		decision := []policy.Decision{policy.DecisionAuto, policy.DecisionAsk, policy.DecisionBlocked, policy.DecisionBlocked}[r.IntN(4)]
		conditional, unattended, path := max(0, r.IntN(5)-2), r.IntN(4) == 0, r.IntN(2) == 0
		// higher: 0 none, 1 final auto, 2 non-final auto, 3 final auto in observe, 4 final blocked.
		// same: 0 none, 1 base auto, 2 unattended auto. relax: 0 none, 1 relaxable_by,
		// 2 relaxing rule, 3 exception, 4 the higher rule's mode unset (enforce by EffMode).
		higher, same, relax := r.IntN(5), r.IntN(3), max(0, r.IntN(8)-3)
		base := func() policy.When {
			if path {
				return policy.When{Kind: policy.OneOrMore{"file_write"}, PathIn: policy.OneOrMore{"migrations"}}
			}
			return policy.When{Kind: policy.OneOrMore{"shell"}, Program: policy.OneOrMore{"acme"}, Subcommand: policy.OneOrMore{"remove"}}
		}
		w := base()
		if conditional == 1 {
			w.Session = &policy.SessionMatcher{Mode: "unattended"}
		}
		if conditional == 2 {
			w.Tags = []string{"destructive"}
		}
		rule := policy.Rule{ID: "acme", When: w, Then: policy.Then{Decision: decision}, Mode: mode}
		permit := policy.Rule{ID: "permit", When: base(), Then: policy.Then{Decision: policy.DecisionAuto}}
		doc := &policy.Document{Version: 1, Name: "acme", File: "acme", Layer: policy.LayerUser, Mode: policy.ModeEnforce, Rules: []policy.Rule{rule}, Scopes: map[string][]string{"migrations": {"/etc/acme/**"}}, Unattended: &policy.Unattended{}}
		if unattended {
			doc.Rules, doc.Unattended.Rules = nil, []policy.Rule{rule}
		}
		switch same {
		case 1:
			doc.Rules = append(doc.Rules, permit)
		case 2:
			doc.Unattended.Rules = append(doc.Unattended.Rules, permit)
		}
		sources := []policy.Source{{Doc: doc}}
		if higher != 0 {
			hw := base()
			if path {
				hw.Tags = []string{"acme"} // keeps the higher rule out of the native deny list
			} else {
				hw.Subcommand = nil
			}
			h := policy.Rule{ID: "higher", When: hw, Then: policy.Then{Decision: policy.DecisionAuto}, Final: higher != 2}
			if higher == 3 {
				h.Mode = policy.ModeObserve
			}
			if higher == 4 {
				h.Then.Decision = policy.DecisionBlocked
			}
			sources = append(sources, policy.Source{Doc: &policy.Document{Version: 1, Name: "acme-org", File: "acme-org", Layer: policy.LayerOrg, Mode: policy.ModeEnforce, Rules: []policy.Rule{h}}})
		}
		c, err := policy.Compile(policy.Merge(sources, policy.MergeOptions{}), policy.CompileOptions{Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Digests: map[string]string{"acme": policy.Digest([]byte("acme")), "acme-org": policy.Digest([]byte("acme-org"))}})
		if err != nil {
			t.Fatal(err)
		}
		ctx := action.PathContext{OS: "darwin", Home: "/Volumes/Work/Dev"}
		scopes, err := action.NewScopes(ctx, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Bind(policy.Sets{Builtin: scopes, Paths: ctx, Scopes: c.Scopes}); err != nil {
			t.Fatal(err)
		}
		// The relaxations below change only the compiled rules the compiler reads; the
		// engine still sees the policy as written, so these cases have no engine oracle.
		var target *policy.CompiledRule
		for li := range c.Layers {
			for ri := range c.Layers[li].Rules {
				switch x := &c.Layers[li].Rules[ri]; {
				case strings.HasSuffix(x.ID, "/acme"):
					target = x
				case relax == 4 && strings.HasSuffix(x.ID, "/higher"):
					x.Mode = ""
				}
			}
		}
		if target == nil {
			t.Fatal("generated rule not compiled")
		}
		raw, err := json.Marshal(base())
		if err != nil {
			t.Fatal(err)
		}
		relaxer := policy.CompiledRule{ID: "user/relaxer", When: raw, Then: policy.CompiledThen{Decision: policy.DecisionAuto}, Mode: policy.ModeEnforce, Relaxes: target.ID}
		switch relax {
		case 1:
			target.RelaxableBy = []policy.Layer{policy.LayerUser}
		case 2:
			c.Layers[len(c.Layers)-1].Rules = append(c.Layers[len(c.Layers)-1].Rules, relaxer)
		case 3:
			c.Exceptions = append(c.Exceptions, policy.CompiledException{CompiledRule: relaxer})
		}
		p, err := ClaudeCode(c, o)
		if err != nil {
			t.Fatal(err)
		}
		deny := "Bash(acme remove)"
		if path {
			deny = "Edit(//etc/acme/**)"
		}
		found := slices.Contains(nativeDenies(t, p), deny)
		shadowed := higher == 1 || higher == 3 && relax == 4
		relaxed := relax == 1 || relax == 2 || relax == 3
		want := mode == policy.ModeEnforce && decision == policy.DecisionBlocked && conditional == 0 && !unattended && !shadowed && !relaxed
		if found != want {
			t.Fatalf("case %d (path=%v higher=%d same=%d relax=%d): native=%v want=%v", i, path, higher, same, relax, found, want)
		}
		seen[found]++
		if !found || path || relax != 0 {
			continue
		}
		for _, session := range []string{"interactive", "unattended"} {
			d := c.Evaluate(policy.Subject{Action: &action.Action{Kind: "shell", Session: schema.Session{Mode: session}, Shell: &schema.ActionShell{Class: "local", Segments: []schema.Segment{{Program: "acme", Subcommand: "remove", Class: "local"}}}}})
			if d.Decision != "blocked" || !d.Enforced {
				t.Fatalf("case %d: native deny disagrees with engine in %s: %s enforced=%v", i, session, d.Decision, d.Enforced)
			}
		}
	}
	if seen[true] < 20 || seen[false] < 20 {
		t.Fatal("generator does not reach both outcomes", seen)
	}
}

func TestNativeClaudeMappings(t *testing.T) {
	for _, scope := range []string{"user", "project", "system"} {
		t.Run(scope, func(t *testing.T) {
			c, o := claudeFixture(t, "baseline")
			o.Scope = scope
			if scope == "system" {
				o.StateHome = "/var/db/secruna"
			}
			c.Scopes["migrations"] = []string{"${workspace}/db/**", "~/.acme/**", "**/private/**", "/etc/acme/**"}
			c.Layers[0].Rules = []policy.CompiledRule{{ID: "user/path", When: json.RawMessage(`{"kind":["file_write"],"path_in":["migrations"]}`), Then: policy.CompiledThen{Decision: policy.DecisionBlocked}, Mode: policy.ModeEnforce}}
			p, err := ClaudeCode(c, o)
			if err != nil {
				t.Fatal(err)
			}
			d := strings.Join(nativeDenies(t, p), "\n")
			for _, want := range []string{"Edit(~/.acme/**)", "Edit(//**/private/**)", "Edit(//etc/acme/**)"} {
				if !strings.Contains(d, want) {
					t.Fatal("missing", want)
				}
			}
			if strings.Contains(d, "Edit(/db/**)") != (scope == "project") {
				t.Fatal("workspace scope")
			}
			if strings.Contains(d, "Read(~/.acme/**)") {
				t.Fatal("write-only rule denies reading")
			}
		})
	}
	for i := range 64 {
		// The conditions are policy keys of a system-layer document, compiled like B.5.2.
		doc := fmt.Sprintf("version: 1\nname: system\nmode: enforce\nnative: {managed_hooks_only: %t, lock_bypass_modes: %t}\n", i&1 != 0, i&32 == 0)
		if i&2 != 0 {
			doc += "mcp: {unlisted: blocked}\n"
		}
		c, o := claudeLayered(t, "baseline", doc)
		if i&4 != 0 {
			o.Scope = "system"
			o.StateHome = "/var/db/secruna"
		}
		if i&8 != 0 {
			c.PolicyMode = policy.ModeObserve
		}
		if i&16 != 0 {
			o.Scope = "project"
		}
		p, err := ClaudeCode(c, o)
		if err != nil {
			t.Fatal(err)
		}
		system, enforce := o.Scope == "system", i&8 == 0
		if hasClaude(p, "allowManagedMcpServersOnly") != (system && enforce && i&3 == 3) {
			t.Fatal("N19 condition", i)
		}
		if hasClaude(p, "allowManagedHooksOnly") != (system && enforce && i&1 != 0) {
			t.Fatal("N15 condition", i)
		}
		if hasClaude(p, "requiredMinimumVersion") != (system && enforce) {
			t.Fatal("N18 condition", i)
		}
		if hasClaude(p, "permissions.disableBypassPermissionsMode") != (enforce && i&32 == 0 && o.Scope != "project") {
			t.Fatal("N12 condition", i)
		}
	}
}

func TestNativeRelaxationAndUnsafeSyntax(t *testing.T) {
	// Each case states its outcome: a plan without the deny and with the note, or a refusal.
	for _, tc := range []struct{ when, note string }{
		{`{"kind":"shell","program":"acme*"}`, "command has no exact native prefix form"},
		{`{"kind":"shell","program":"acme","subcommand":"remove)"}`, "command has no exact native prefix form"},
		{`{"kind":"file_write","path_in":"missing"}`, "scope has no native path form"},
		{`{"kind":"shell","program":"acme","unexpected":true}`, ""},
		{`null`, ""},
	} {
		t.Run(tc.when, func(t *testing.T) {
			c, o := claudeFixture(t, "baseline")
			c.Layers[0].Rules = []policy.CompiledRule{{ID: "user/test", When: json.RawMessage(tc.when), Then: policy.CompiledThen{Decision: policy.DecisionBlocked}, Mode: policy.ModeEnforce}}
			p, err := ClaudeCode(c, o)
			if tc.note == "" {
				if !errors.Is(err, ErrInput) {
					t.Fatal("unparsable matcher not refused:", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range nativeDenies(t, p) {
				if strings.Contains(d, "acme") {
					t.Fatal("unsafe native", d)
				}
			}
			if !slices.Contains(p.Notes, policy.CompileNote{RuleID: "user/test", Client: claudeClient, Note: tc.note}) {
				t.Fatal("missing compile note", p.Notes)
			}
		})
	}
}

// TestNativeRelaxableNote: a block that a relaxation or a higher rule may lift stays in
// the hook, and the plan says so for each matcher that has a native form.
func TestNativeRelaxableNote(t *testing.T) {
	note := policy.CompileNote{RuleID: "user/deny", Client: claudeClient, Note: "block may be relaxed or overridden; native deny omitted"}
	for _, when := range []string{`{"kind":"shell","program":"acme"}`, `{"kind":"file_write","path_in":"acme"}`} {
		for name, relax := range map[string]func(*policy.Compiled){
			"none":         func(*policy.Compiled) {},
			"relaxable_by": func(c *policy.Compiled) { c.Layers[0].Rules[0].RelaxableBy = []policy.Layer{policy.LayerUser} },
			"exception": func(c *policy.Compiled) {
				c.Exceptions = []policy.CompiledException{{CompiledRule: policy.CompiledRule{Relaxes: "user/deny"}}}
			},
			"higher final": func(c *policy.Compiled) {
				org := policy.CompiledLayer{Layer: policy.LayerOrg, Rules: []policy.CompiledRule{{ID: "org/permit", When: json.RawMessage(when), Then: policy.CompiledThen{Decision: policy.DecisionAuto}, Mode: policy.ModeEnforce, Final: true}}}
				c.Layers = append([]policy.CompiledLayer{org}, c.Layers...)
			},
		} {
			t.Run(name+"/"+when, func(t *testing.T) {
				c, o := claudeFixture(t, "baseline")
				c.Scopes["acme"] = []string{"/etc/acme/**"}
				c.Layers[0].Rules = []policy.CompiledRule{{ID: "user/deny", When: json.RawMessage(when), Then: policy.CompiledThen{Decision: policy.DecisionBlocked}, Mode: policy.ModeEnforce}}
				relax(c)
				p, err := ClaudeCode(c, o)
				if err != nil {
					t.Fatal(err)
				}
				if got := strings.Contains(strings.Join(nativeDenies(t, p), "\n"), "acme"); got != (name == "none") {
					t.Fatal("native deny written:", got)
				}
				if got := slices.Contains(p.Notes, note); got != (name != "none") {
					t.Fatal("compile note present:", got, p.Notes)
				}
			})
		}
	}
}

// TestClaudeWindowsGlob checks the POSIX form Claude Code gives Windows paths: C:\x is /c/x,
// so an absolute pattern is //c/x (B.6 N1, [B-5]).
func TestClaudeWindowsGlob(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{`C:/ProgramData/acme/**`, "//c/ProgramData/acme/**"},
		{`D:\acme\secret.txt`, "//d/acme/secret.txt"},
		{`c:/acme`, "//c/acme"},
		{`1:/acme`, ""},
		{`C:acme`, ""},
		{`C:/`, ""},
	} {
		got, ok := claudeGlob(tc.in, "user")
		if ok != (tc.want != "") || got != tc.want {
			t.Fatalf("%s: got %q ok=%v, want %q", tc.in, got, ok, tc.want)
		}
	}
	c, o := claudeFixture(t, "baseline")
	o.OS, o.UserHome, o.StateHome, o.BinaryPath = "windows", `C:\Users\alice`, `C:\Users\alice\.secruna`, `C:\Program Files\secruna\secruna.exe`
	c.Scopes["migrations"] = []string{`C:\acme\db\**`}
	c.Layers[0].Rules = []policy.CompiledRule{{ID: "user/path", When: json.RawMessage(`{"kind":["file_write"],"path_in":["migrations"]}`), Then: policy.CompiledThen{Decision: policy.DecisionBlocked}, Mode: policy.ModeEnforce}}
	p, err := ClaudeCode(c, o)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(nativeDenies(t, p), "Edit(//c/acme/db/**)") {
		t.Fatal("drive-letter scope not in POSIX form", nativeDenies(t, p))
	}
}
