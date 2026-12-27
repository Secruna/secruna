// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/mcpid"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

func TestMCPNativeIdentity(t *testing.T) {
	for _, tc := range []struct{ identity, name, decision string }{
		{"match", "configured", "blocked"},
		{"absent", "configured", "blocked"},
		{"mismatch", "configured", "blocked"},
		{"match", "registry", "blocked"},
		{"absent", "registry", "blocked"},
		{"mismatch", "registry", "blocked"},
		{"match", "registry", "auto"},
		{"absent", "registry", "auto"},
		{"mismatch", "registry", "auto"},
	} {
		t.Run(tc.identity+"/"+tc.name+"/"+tc.decision, func(t *testing.T) {
			identity := tc.identity
			c, o := claudeFixture(t, "baseline")
			entry := mcpid.Entry{Command: "node", Args: []string{"${workspaceFolder}/server.js"}, EnvKeys: []string{"ACME_MODE"}}
			id, err := mcpid.LaunchID(entry, mcpid.Context{})
			if err != nil {
				t.Fatal(err)
			}
			pin := id.ID
			if identity == "absent" {
				pin = ""
			}
			if identity == "mismatch" {
				pin = "sl1:00000000000000000000000000"
			}
			o.Servers = []ClaudeMCPServer{{Name: tc.name, Entry: entry}}
			c.Defaults[len(c.Defaults)-1]["mcp.unlisted"] = policy.DecisionBlocked
			c.UnattendedDefaults[len(c.UnattendedDefaults)-1]["mcp.unlisted"] = policy.DecisionBlocked
			c.MCP[len(c.MCP)-1] = map[string]policy.CompiledServer{"registry": {Identity: pin, Values: map[string]policy.CompiledEntry{"default": {Then: policy.CompiledThen{Decision: policy.Decision(tc.decision)}}, "tools.delete_*": {Then: policy.CompiledThen{Decision: policy.DecisionBlocked}}}}}
			p, err := ClaudeCode(c, o)
			if err != nil {
				t.Fatal(err)
			}
			match := identity == "match"
			if hasClaude(p, "deniedMcpServers") != (match && tc.decision == "blocked") {
				t.Fatal("identity gate failed")
			}
			var allowed []claudeNativeServer
			for _, e := range p.Elements {
				if e.Path[0] == "allowedMcpServers" {
					if err := json.Unmarshal(e.Value, &allowed); err != nil {
						t.Fatal(err)
					}
				}
			}
			if match && tc.decision == "auto" {
				want := []claudeNativeServer{{Command: append([]string{entry.Command}, entry.Args...)}}
				if diff := cmp.Diff(want, allowed); diff != "" {
					t.Fatal("matched allow entry (-want +got):", diff)
				}
			} else if len(allowed) != 0 {
				t.Fatal("allow entry without a permitted matching identity")
			}
			if strings.Contains(strings.Join(nativeDenies(t, p), ","), "mcp__"+tc.name+"__delete_*") != match {
				t.Fatal("tool identity gate failed")
			}
			if !match {
				for _, e := range p.Elements {
					if e.Path[0] == "allowedMcpServers" && string(e.Value) != "[]" {
						t.Fatal("identity-less entry allowed", string(e.Value))
					}
				}
				// B.6.1 step 5 is for an identity that matches nothing; step 3 for no identity. A
				// server configured under the registry name with another launch is named as such.
				wantNotes := []policy.CompileNote{{RuleID: "registry.registry", Client: claudeClient, Note: "server registry is not configured in claude-code; native allowlist entry not written"}}
				if tc.name == "registry" {
					wantNotes[0].Note = "server registry is configured in claude-code with a different launch_id; native entry not written"
				}
				if identity == "absent" {
					wantNotes[0].Note = "server registry has no identity; native entry not written"
				}
				if identity == "absent" && tc.decision == "auto" {
					wantNotes = append([]policy.CompileNote{{RuleID: "registry.registry", Client: claudeClient, Note: "name-only registry decisions may permit calls; native MCP allowlist omitted"}}, wantNotes...)
				}
				if diff := cmp.Diff(wantNotes, p.Notes); diff != "" {
					t.Fatal("compile notes (-want +got):", diff)
				}
			} else {
				for _, e := range p.Elements {
					if e.Path[0] == "deniedMcpServers" && !strings.Contains(string(e.Value), "${workspaceFolder}/server.js") {
						t.Fatal("config text changed")
					}
				}
			}
		})
	}
}

func TestMCPNativeUnpinnedPermit(t *testing.T) {
	for _, scope := range []string{"user", "project", "system"} {
		for _, tc := range []struct {
			name, identity, defaultDecision, toolDecision string
			omitAllowlist                                 bool
		}{
			{"default-auto", "", "auto", "", true},
			{"default-ask", "", "ask", "", true},
			{"tool-auto", "", "blocked", "auto", true},
			{"tool-ask", "", "blocked", "ask", true},
			{"implicit-default", "", "", "auto", true},
			{"fully-blocked", "", "blocked", "blocked", false},
			{"unlisted-fallback", "", "", "", false},
			{"stale-identity", "sl1:00000000000000000000000000", "auto", "auto", false},
			{"matched-identity", "match", "auto", "auto", false},
		} {
			t.Run(scope+"/"+tc.name, func(t *testing.T) {
				_, o := claudeFixture(t, "baseline")
				o.Scope = scope
				if scope == "system" {
					o.StateHome = "/var/db/secruna"
				}
				o.Servers = []ClaudeMCPServer{{Name: "acme", Entry: mcpid.Entry{URL: "https://example.com/mcp"}}}
				id, err := mcpid.LaunchID(o.Servers[0].Entry, mcpid.Context{})
				if err != nil {
					t.Fatal(err)
				}
				server := policy.MCPServer{Identity: tc.identity, Tools: map[string]policy.Then{}}
				if tc.identity == "match" {
					server.Identity = id.ID
				}
				if tc.defaultDecision != "" {
					server.Default = &policy.Then{Decision: policy.Decision(tc.defaultDecision)}
				}
				if tc.toolDecision != "" {
					server.Tools["read"] = policy.Then{Decision: policy.Decision(tc.toolDecision)}
				}
				doc := &policy.Document{Version: 1, Name: "acme", File: "acme", Layer: policy.LayerUser, Mode: policy.ModeEnforce, MCP: &policy.MCP{Unlisted: policy.DecisionBlocked, Servers: map[string]policy.MCPServer{"acme": server}}}
				c, err := policy.Compile(policy.Merge([]policy.Source{{Doc: doc}}, policy.MergeOptions{}), policy.CompileOptions{Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Digests: map[string]string{"acme": policy.Digest([]byte("acme"))}})
				if err != nil {
					t.Fatal(err)
				}
				c.Native.ManagedHooksOnly = true
				if err := c.Bind(linuxDevice(t)); err != nil {
					t.Fatal(err)
				}
				for _, session := range []string{"interactive", "unattended"} {
					d := c.Evaluate(policy.Subject{Action: &action.Action{Kind: "mcp_call", Session: schema.Session{Mode: session}, MCP: &schema.ActionMCP{Server: "acme", Tool: "read", ServerIdentity: id.ID}}})
					// Ask may block unattended, but can permit interactive calls.
					wantBlocked := !tc.omitAllowlist && tc.identity != "match"
					if session == "interactive" && (d.Decision == "blocked") != wantBlocked {
						t.Fatalf("unexpected hook decision: %s", d.Decision)
					}
					if tc.identity != "" && tc.identity != "match" && d.Decision != "blocked" {
						t.Fatal("mismatched identity did not use blocked unlisted default")
					}
				}
				p, err := ClaudeCode(c, o)
				if err != nil {
					t.Fatal(err)
				}
				wantAllowlist := !tc.omitAllowlist && scope != "project"
				if hasClaude(p, "allowedMcpServers") != wantAllowlist || hasClaude(p, "allowManagedMcpServersOnly") != (wantAllowlist && scope == "system") {
					t.Fatal("native allowlist can block a hook-permitted server")
				}
				if hasClaude(p, "deniedMcpServers") {
					t.Fatal("server deny without a matching blocked identity")
				}
				for _, e := range p.Elements {
					if e.Path[0] == "allowedMcpServers" && (string(e.Value) != "[]") != (tc.identity == "match") {
						t.Fatal("native allow entry without a matching identity")
					}
				}
				if tc.omitAllowlist && scope != "project" && !slices.ContainsFunc(p.Notes, func(n policy.CompileNote) bool {
					return strings.Contains(n.Note, "native MCP allowlist omitted")
				}) {
					t.Fatal("missing allowlist omission note")
				}
			})
		}
	}
}

func TestMCPNativeMixedUnpinnedPermit(t *testing.T) {
	for _, scope := range []string{"user", "project", "system"} {
		for _, reverse := range []bool{false, true} {
			for _, decision := range []policy.Decision{policy.DecisionAuto, policy.DecisionAsk} {
				t.Run(fmt.Sprintf("%s/%s/reverse=%t", scope, decision, reverse), func(t *testing.T) {
					c, o := claudeFixture(t, "baseline")
					o.Scope = scope
					if scope == "system" {
						o.StateHome = "/var/db/secruna"
					}
					c.Native.ManagedHooksOnly = true
					c.Defaults[len(c.Defaults)-1]["mcp.unlisted"] = policy.DecisionBlocked
					c.UnattendedDefaults[len(c.UnattendedDefaults)-1]["mcp.unlisted"] = policy.DecisionBlocked
					o.Servers = []ClaudeMCPServer{
						{Name: "acme", Entry: mcpid.Entry{URL: "https://example.com/mcp"}},
						{Name: "docs", Entry: mcpid.Entry{URL: "https://example.com/docs"}},
						{Name: "blocked", Entry: mcpid.Entry{URL: "https://example.com/blocked"}},
					}
					registry := map[string]policy.CompiledServer{}
					for _, s := range o.Servers {
						id, err := mcpid.LaunchID(s.Entry, s.Context)
						if err != nil {
							t.Fatal(err)
						}
						d := policy.DecisionAuto
						if s.Name == "blocked" {
							d = policy.DecisionBlocked
						}
						pin := id.ID
						if s.Name == "acme" {
							pin, d = "", decision
						}
						registry[s.Name] = policy.CompiledServer{Identity: pin, Values: map[string]policy.CompiledEntry{"default": {Then: policy.CompiledThen{Decision: d}}}}
					}
					c.MCP[len(c.MCP)-1] = registry
					if reverse {
						slices.Reverse(o.Servers)
					}
					p, err := ClaudeCode(c, o)
					if err != nil {
						t.Fatal(err)
					}
					if hasClaude(p, "allowedMcpServers") || hasClaude(p, "allowManagedMcpServersOnly") {
						t.Fatal("native allowlist blocks a permitted unpinned server in a mixed configuration")
					}
					var denied []claudeNativeServer
					for _, e := range p.Elements {
						if e.Path[0] == "deniedMcpServers" {
							if err := json.Unmarshal(e.Value, &denied); err != nil {
								t.Fatal(err)
							}
						}
					}
					if diff := cmp.Diff([]claudeNativeServer{{URL: "https://example.com/blocked"}}, denied); diff != "" {
						t.Fatal("independent identity-matched deny lost (-want +got):", diff)
					}
				})
			}
		}
	}
}

func TestMCPNativeToolExceptions(t *testing.T) {
	c, o := claudeFixture(t, "baseline")
	o.Servers = []ClaudeMCPServer{{Name: "acme", Entry: mcpid.Entry{URL: "https://example.com/mcp"}}}
	id, err := mcpid.LaunchID(o.Servers[0].Entry, mcpid.Context{})
	if err != nil {
		t.Fatal(err)
	}
	reg := policy.CompiledServer{Identity: id.ID, Values: map[string]policy.CompiledEntry{"default": {Then: policy.CompiledThen{Decision: policy.DecisionBlocked}}, "tools.read": {Then: policy.CompiledThen{Decision: policy.DecisionAuto}}, "tools.delete_*": {Then: policy.CompiledThen{Decision: policy.DecisionBlocked}}, "tools.delete_one": {Then: policy.CompiledThen{Decision: policy.DecisionAuto}}, "tools.drop?": {Then: policy.CompiledThen{Decision: policy.DecisionBlocked}}}}
	c.MCP[len(c.MCP)-1] = map[string]policy.CompiledServer{"acme": reg}
	p, err := ClaudeCode(c, o)
	if err != nil {
		t.Fatal(err)
	}
	if hasClaude(p, "deniedMcpServers") {
		t.Fatal("weaker tool denied")
	}
	for _, d := range nativeDenies(t, p) {
		if strings.HasPrefix(d, "mcp__") {
			t.Fatal("tool glob overrides an exact weaker tool or unsupported glob", d)
		}
	}
}

// TestMCPNativeWildcardURL: serverUrl is a pattern in Claude Code. A configured URL with "*"
// may stand in a deny, but an allow entry would admit more than the pinned launch.
func TestMCPNativeWildcardURL(t *testing.T) {
	for _, decision := range []policy.Decision{policy.DecisionAuto, policy.DecisionBlocked} {
		c, o := claudeFixture(t, "baseline")
		o.Scope = "system"
		o.StateHome = "/var/db/secruna"
		c.Native.ManagedHooksOnly = true
		c.Defaults[len(c.Defaults)-1]["mcp.unlisted"] = policy.DecisionBlocked
		c.UnattendedDefaults[len(c.UnattendedDefaults)-1]["mcp.unlisted"] = policy.DecisionBlocked
		o.Servers = []ClaudeMCPServer{{Name: "acme", Entry: mcpid.Entry{URL: "https://example.com/*"}}}
		id, err := mcpid.LaunchID(o.Servers[0].Entry, mcpid.Context{})
		if err != nil {
			t.Fatal(err)
		}
		c.MCP[len(c.MCP)-1] = map[string]policy.CompiledServer{"acme": {Identity: id.ID, Values: map[string]policy.CompiledEntry{"default": {Then: policy.CompiledThen{Decision: decision}}}}}
		p, err := ClaudeCode(c, o)
		if err != nil {
			t.Fatal(err)
		}
		if decision == policy.DecisionBlocked != hasClaude(p, "deniedMcpServers") {
			t.Fatal("wildcard deny", decision)
		}
		if decision == policy.DecisionAuto && (hasClaude(p, "allowedMcpServers") || hasClaude(p, "allowManagedMcpServersOnly")) {
			t.Fatal("wildcard URL widened the native allowlist")
		}
		if decision == policy.DecisionAuto && !slices.ContainsFunc(p.Notes, func(n policy.CompileNote) bool { return strings.Contains(n.Note, "native MCP allowlist omitted") }) {
			t.Fatal("missing omission note")
		}
	}
}

// TestMCPNativeEffectiveRegistry: the last entry of Compiled.MCP and of the default folds is
// the fold over every layer (policy.Compiled), so a block written by a higher layer counts.
func TestMCPNativeEffectiveRegistry(t *testing.T) {
	_, o := claudeFixture(t, "baseline")
	o.Servers = []ClaudeMCPServer{{Name: "acme", Entry: mcpid.Entry{URL: "https://example.com/mcp"}}, {Name: "docs", Entry: mcpid.Entry{URL: "https://example.com/docs"}}}
	ids := []string{}
	for _, s := range o.Servers {
		id, err := mcpid.LaunchID(s.Entry, mcpid.Context{})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id.ID)
	}
	org := &policy.Document{Version: 1, Name: "acme-org", File: "acme-org", Layer: policy.LayerOrg, Mode: policy.ModeEnforce, MCP: &policy.MCP{Unlisted: policy.DecisionBlocked, Servers: map[string]policy.MCPServer{"acme": {Identity: ids[0], Default: &policy.Then{Decision: policy.DecisionBlocked}}}}}
	user := &policy.Document{Version: 1, Name: "acme", File: "acme", Layer: policy.LayerUser, Mode: policy.ModeEnforce, MCP: &policy.MCP{Servers: map[string]policy.MCPServer{"docs": {Identity: ids[1], Default: &policy.Then{Decision: policy.DecisionAuto}}}}}
	c, err := policy.Compile(policy.Merge([]policy.Source{{Doc: user}, {Doc: org}}, policy.MergeOptions{}), policy.CompileOptions{Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Digests: map[string]string{"acme": policy.Digest([]byte("acme")), "acme-org": policy.Digest([]byte("acme-org"))}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := ClaudeCode(c, o)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, e := range p.Elements {
		got[e.Path[0]] = string(e.Value)
	}
	want := map[string]string{"allowedMcpServers": `[{"serverUrl":"https://example.com/docs"}]`, "deniedMcpServers": `[{"serverUrl":"https://example.com/mcp"}]`}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s = %s, want %s", k, got[k], v)
		}
	}
}

func TestMCPUnlistedSessionOverride(t *testing.T) {
	c, o := claudeFixture(t, "baseline")
	c.Defaults[len(c.Defaults)-1]["mcp.unlisted"] = policy.DecisionBlocked
	c.UnattendedDefaults[len(c.UnattendedDefaults)-1]["mcp.unlisted"] = policy.DecisionAuto
	p, err := ClaudeCode(c, o)
	if err != nil {
		t.Fatal(err)
	}
	if hasClaude(p, "allowedMcpServers") {
		t.Fatal("allowlist would block servers allowed in unattended mode")
	}
}

func TestMCPRuleOverridesUnlisted(t *testing.T) {
	c, o := claudeFixture(t, "baseline")
	c.Defaults[len(c.Defaults)-1]["mcp.unlisted"] = policy.DecisionBlocked
	c.UnattendedDefaults[len(c.UnattendedDefaults)-1]["mcp.unlisted"] = policy.DecisionBlocked
	c.Layers[0].Rules = append(c.Layers[0].Rules, policy.CompiledRule{ID: "user/permit", When: json.RawMessage(`{"kind":"mcp_call","mcp":{"server":"acme"}}`), Then: policy.CompiledThen{Decision: policy.DecisionAuto}, Mode: policy.ModeEnforce})
	p, err := ClaudeCode(c, o)
	if err != nil {
		t.Fatal(err)
	}
	if hasClaude(p, "allowedMcpServers") {
		t.Fatal("allowlist ignores a rule that permits an unlisted server")
	}
}

// TestMCPNativeUndiscovered: nil Servers means that no discovery ran. An allowlist that
// may leave out a permitted server must not be written then; an empty result may be.
func TestMCPNativeUndiscovered(t *testing.T) {
	const undiscovered = "configured MCP servers were not discovered; native entry not written"
	for _, tc := range []struct {
		name, server string
		servers      []ClaudeMCPServer
		allowlist    bool
		notes        []string
	}{
		{"empty registry", "", nil, true, nil},
		{"pinned permit", "{identity: %q, default: auto}", nil, false, []string{"configured MCP servers were not discovered; native MCP allowlist omitted", undiscovered}},
		{"tool permit", `{identity: %q, default: blocked, tools: {"read": auto}}`, nil, false, []string{"configured MCP servers were not discovered; native MCP allowlist omitted", undiscovered}},
		{"pinned block", "{identity: %q, default: blocked}", nil, true, []string{undiscovered}},
		{"discovered none", "{identity: %q, default: auto}", []ClaudeMCPServer{}, true, []string{"server acme is not configured in claude-code; native allowlist entry not written"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := "version: 1\nname: system\nmode: enforce\nnative: {managed_hooks_only: true}\nmcp:\n  unlisted: blocked\n"
			if tc.server != "" {
				doc += "  servers:\n    acme: " + fmt.Sprintf(tc.server, "sl1:00000000000000000000000000") + "\n"
			}
			c, o := claudeLayered(t, "baseline", doc)
			o.Scope, o.StateHome, o.Servers = "system", "/var/db/secruna", tc.servers
			p, err := ClaudeCode(c, o)
			if err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{"allowedMcpServers", "allowManagedMcpServersOnly"} {
				if hasClaude(p, key) != tc.allowlist {
					t.Errorf("%s written = %v, want %v", key, !tc.allowlist, tc.allowlist)
				}
			}
			var notes []string
			for _, n := range p.Notes {
				if n.RuleID == "registry.acme" {
					notes = append(notes, n.Note)
				}
			}
			if diff := cmp.Diff(tc.notes, notes); diff != "" {
				t.Error("compile notes (-want +got):", diff)
			}
		})
	}
}

// TestMCPNativeRefusedServers: a server list the compiler cannot trust refuses the plan.
func TestMCPNativeRefusedServers(t *testing.T) {
	for name, servers := range map[string][]ClaudeMCPServer{
		"no launch": {{Name: "acme"}},
		"too many":  make([]ClaudeMCPServer, 4097),
	} {
		c, o := claudeFixture(t, "baseline")
		o.Servers = servers
		if _, err := ClaudeCode(c, o); !errors.Is(err, ErrInput) {
			t.Errorf("%s: err = %v, want ErrInput", name, err)
		}
	}
}

// TestMCPNativeExceptionPermit: an exception that permits an MCP call, or whose matcher
// cannot be read, may permit an unlisted server: no allowlist is written.
func TestMCPNativeExceptionPermit(t *testing.T) {
	for _, when := range []string{`{"kind":["mcp_call"]}`, `{`} {
		c, o := claudeFixture(t, "strict")
		c.Exceptions = []policy.CompiledException{{CompiledRule: policy.CompiledRule{ID: "user/except", When: json.RawMessage(when), Then: policy.CompiledThen{Decision: policy.DecisionAuto}, Mode: policy.ModeEnforce}}}
		p, err := ClaudeCode(c, o)
		if err != nil {
			t.Fatal(err)
		}
		if hasClaude(p, "allowedMcpServers") {
			t.Error("allowlist ignores an exception", when)
		}
		if !slices.Contains(p.Notes, policy.CompileNote{RuleID: "user/except", Client: claudeClient, Note: "MCP exceptions may permit calls; native MCP allowlist omitted"}) {
			t.Error("missing compile note", when, p.Notes)
		}
	}
}
