// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/model"
)

// ruleView is a permission_rule node reduced to its kind fields, each shown
// as "unknown", "null" or its JSON text, so that a table states Unknown and
// absent separately.
type ruleView struct {
	List, Raw, Tool, Specifier, FirstToken, Wildcard, Server, MCPTool string
	// Approve is set on VS Code auto-approve nodes only; "" when absent.
	Approve string
}

func show(v model.Value) string {
	if v.IsUnknown() {
		return "unknown"
	}
	b, err := v.MarshalJSON()
	if err != nil {
		return "marshal error: " + err.Error()
	}
	return string(b)
}

func viewRule(t *testing.T, n model.Node) ruleView {
	t.Helper()
	if n.Kind != KindPermissionRule {
		t.Fatalf("node kind %q, want %q", n.Kind, KindPermissionRule)
	}
	f := map[string]string{}
	for i, m := range n.Fields {
		if _, dup := f[m.Key]; dup {
			t.Errorf("field %d %q repeated", i, m.Key)
		}
		f[m.Key] = show(m.Value)
	}
	return ruleView{
		List: f["list"], Raw: f["raw"], Tool: f["tool"], Specifier: f["specifier"], FirstToken: f["first_token"],
		Wildcard: f["wildcard_after_first_token"], Server: f["server"], MCPTool: f["mcp_tool"],
		Approve: f["approve"],
	}
}

// permissionRules parses data as the settings file of client at scope and
// returns the permission_rule nodes produced from its doc.
func permissionRules(t *testing.T, client string, scope model.Scope, p, data string) []model.Node {
	t.Helper()
	u := UnitInput{ID: "local/acme", Kind: "repository"}
	f := FileInput{Path: p, Client: client, Scope: scope, Format: "jsonc", Settings: true, Data: []byte(data)}
	r := modelSettings(context.Background(), u, f)
	if r.node == nil {
		t.Fatalf("settings fixture did not parse: %v", r.diags)
	}
	nodes := ModelPermissions(u, f, r.node.Fields[0].Value)
	for _, n := range nodes {
		if n.Unit != "local/acme" || n.File != p || n.Client != client || n.Scope != scope {
			t.Errorf("common fields %+v", n)
		}
	}
	return nodes
}

func q(s string) string { return strconv.Quote(s) }

// TestPermissionRuleSyntax is the rule syntax table per client
// (scan-engine §3.4; claude-code notes §2.1, cursor notes §3.3,
// github-copilot notes §2.2).
func TestPermissionRuleSyntax(t *testing.T) {
	const (
		null = "null"
		yes  = "true"
		no   = "false"
	)
	cases := []struct {
		client string
		scope  model.Scope
		list   string
		raw    string
		want   ruleView
	}{
		// Claude Code.
		{"claude-code", model.ScopeProject, "allow", "Bash(npm run test:*)", ruleView{Tool: q("Bash"), Specifier: q("npm run test *"), FirstToken: q("npm"), Wildcard: yes, Server: null, MCPTool: null}},
		{"claude-code", model.ScopeProject, "allow", "Bash(*)", ruleView{Tool: q("Bash"), Specifier: q("*"), FirstToken: q("*"), Wildcard: no, Server: null, MCPTool: null}},
		{"claude-code", model.ScopeProject, "deny", "Bash", ruleView{Tool: q("Bash"), Specifier: null, FirstToken: null, Wildcard: no, Server: null, MCPTool: null}},
		{"claude-code", model.ScopeProject, "allow", "Bash(git *)", ruleView{Tool: q("Bash"), Specifier: q("git *"), FirstToken: q("git"), Wildcard: yes, Server: null, MCPTool: null}},
		{"claude-code", model.ScopeProject, "allow", "Bash(git status)", ruleView{Tool: q("Bash"), Specifier: q("git status"), FirstToken: q("git"), Wildcard: no, Server: null, MCPTool: null}},
		{"claude-code", model.ScopeProject, "ask", "WebFetch(domain:example.com)", ruleView{Tool: q("WebFetch"), Specifier: q("domain:example.com"), FirstToken: null, Wildcard: no, Server: null, MCPTool: null}},
		{"claude-code", model.ScopeProject, "allow", "Edit(src/**)", ruleView{Tool: q("Edit"), Specifier: q("src/**"), FirstToken: null, Wildcard: no, Server: null, MCPTool: null}},
		{"claude-code", model.ScopeProject, "allow", "mcp__linear__*", ruleView{Tool: q("mcp"), Specifier: null, FirstToken: null, Wildcard: no, Server: q("linear"), MCPTool: q("*")}},
		{"claude-code", model.ScopeProject, "allow", "mcp__linear", ruleView{Tool: q("mcp"), Specifier: null, FirstToken: null, Wildcard: no, Server: q("linear"), MCPTool: null}},
		{"claude-code", model.ScopeProject, "deny", "mcp__plugin_p_s__list_issues", ruleView{Tool: q("mcp"), Specifier: null, FirstToken: null, Wildcard: no, Server: q("plugin_p_s"), MCPTool: q("list_issues")}},
		// Cursor CLI.
		{"cursor", model.ScopeProject, "allow", "Shell(*)", ruleView{Tool: q("Shell"), Specifier: q("*"), FirstToken: q("*"), Wildcard: no, Server: null, MCPTool: null}},
		{"cursor", model.ScopeProject, "allow", "Shell(curl:*)", ruleView{Tool: q("Shell"), Specifier: q("curl *"), FirstToken: q("curl"), Wildcard: yes, Server: null, MCPTool: null}},
		{"cursor", model.ScopeProject, "deny", "Mcp(linear:list_issues)", ruleView{Tool: q("Mcp"), Specifier: q("linear:list_issues"), FirstToken: null, Wildcard: no, Server: q("linear"), MCPTool: q("list_issues")}},
		{"cursor", model.ScopeProject, "allow", "WebFetch(*.example.com)", ruleView{Tool: q("WebFetch"), Specifier: q("*.example.com"), FirstToken: null, Wildcard: no, Server: null, MCPTool: null}},
		// Copilot managed settings.
		{"copilot", model.ScopeManaged, "ask", "Shell(git push *)", ruleView{Tool: q("Shell"), Specifier: q("git push *"), FirstToken: q("git"), Wildcard: yes, Server: null, MCPTool: null}},
		{"copilot", model.ScopeManaged, "deny", "PowerShell(Remove-Item *)", ruleView{Tool: q("PowerShell"), Specifier: q("Remove-Item *"), FirstToken: q("Remove-Item"), Wildcard: yes, Server: null, MCPTool: null}},
		{"copilot", model.ScopeManaged, "allow", "Domain(*.example.com)", ruleView{Tool: q("Domain"), Specifier: q("*.example.com"), FirstToken: null, Wildcard: no, Server: null, MCPTool: null}},
	}
	for _, c := range cases {
		t.Run(c.client+"/"+c.raw, func(t *testing.T) {
			doc := `{"permissions": {"` + c.list + `": [` + q(c.raw) + `]}}`
			nodes := permissionRules(t, c.client, c.scope, "settings.json", doc)
			if len(nodes) != 1 {
				t.Fatalf("got %d nodes, want 1", len(nodes))
			}
			want := c.want
			want.List, want.Raw = q(c.list), q(c.raw)
			if got := viewRule(t, nodes[0]); !reflect.DeepEqual(got, want) {
				t.Errorf("\ngot  %+v\nwant %+v", got, want)
			}
		})
	}
}

// TestPermissionRuleUnparsable: an entry that does not parse is kept with
// tool Unknown and its raw text; its derived fields are Unknown, never a
// definite "no wildcard" (criterion 3).
func TestPermissionRuleUnparsable(t *testing.T) {
	unknownFields := ruleView{Tool: "unknown", Specifier: "unknown", FirstToken: "unknown", Wildcard: "unknown", Server: "unknown", MCPTool: "unknown"}
	for _, raw := range []string{`"Bash(git status"`, `""`, `"Bash()"`, `"(x)"`, `"mcp__"`, `"mcp__linear(x)"`, `"Mcp(linear)"`, `42`, `{"tool": "Bash"}`} {
		t.Run(raw, func(t *testing.T) {
			nodes := permissionRules(t, "claude-code", model.ScopeProject, ".claude/settings.json", `{"permissions": {"allow": [`+raw+`]}}`)
			if len(nodes) != 1 {
				t.Fatalf("got %d nodes, want 1", len(nodes))
			}
			want := unknownFields
			want.List, want.Raw = q("allow"), raw
			if raw[0] != '"' {
				want.Raw = "unknown"
			}
			if got := viewRule(t, nodes[0]); !reflect.DeepEqual(got, want) {
				t.Errorf("\ngot  %+v\nwant %+v", got, want)
			}
		})
	}
	t.Run("list is not an array", func(t *testing.T) {
		nodes := permissionRules(t, "claude-code", model.ScopeProject, ".claude/settings.json", `{"permissions": {"deny": "Bash"}}`)
		if len(nodes) != 1 {
			t.Fatalf("got %d nodes, want 1", len(nodes))
		}
		want := unknownFields
		want.List, want.Raw = q("deny"), "unknown"
		if got := viewRule(t, nodes[0]); !reflect.DeepEqual(got, want) {
			t.Errorf("\ngot  %+v\nwant %+v", got, want)
		}
	})
}

// TestPermissionRuleLists: lists per client, in document order; the lists a
// client does not read, and Copilot rules outside managed scope, yield no
// node.
func TestPermissionRuleLists(t *testing.T) {
	const doc = `{"permissions": {"deny": ["Read(./.env)"], "allow": ["Bash(ls)", "Bash(pwd)"], "ask": ["Bash(rm *)"]}}`
	cases := []struct {
		client string
		scope  model.Scope
		want   []string
	}{
		{"claude-code", model.ScopeProject, []string{"deny Read(./.env)", "allow Bash(ls)", "allow Bash(pwd)", "ask Bash(rm *)"}},
		{"cursor", model.ScopeProject, []string{"deny Read(./.env)", "allow Bash(ls)", "allow Bash(pwd)"}},
		{"copilot", model.ScopeManaged, []string{"deny Read(./.env)", "allow Bash(ls)", "allow Bash(pwd)", "ask Bash(rm *)"}},
		{"copilot", model.ScopeProject, nil},
		{"codex", model.ScopeProject, nil},
	}
	for _, c := range cases {
		t.Run(c.client+"/"+string(c.scope), func(t *testing.T) {
			var got []string
			for _, n := range permissionRules(t, c.client, c.scope, "settings.json", doc) {
				v := viewRule(t, n)
				l, _ := strconv.Unquote(v.List)
				r, _ := strconv.Unquote(v.Raw)
				got = append(got, l+" "+r)
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// TestPermissionRuleVSCodeAutoApprove: every entry of
// chat.tools.terminal.autoApprove has list auto_approve (criterion 4) and an
// approve field: true, false for an entry explicitly set to false (kept so
// that a deny-style entry leaves a trace), Unknown for a value of another
// form (fail closed: never a definite false).
func TestPermissionRuleVSCodeAutoApprove(t *testing.T) {
	const doc = `{
	  // JSONC, as VS Code writes it
	  "chat.tools.terminal.autoApprove": {
	    "git status": true,
	    "npm *": true,
	    "rm": false,
	    "/^curl .*/": {"approve": true, "matchCommandLine": true},
	    "make": {"approve": false},
	    "bash": "yes",
	    "sh": {"matchCommandLine": true},
	    "node": {"approve": "no"}
	  }
	}`
	nodes := permissionRules(t, "vscode", model.ScopeProject, ".vscode/settings.json", doc)
	entry := func(raw, first, wild, approve string) ruleView {
		return ruleView{List: q("auto_approve"), Raw: q(raw), Tool: q("Shell"), Specifier: q(raw), FirstToken: q(first), Wildcard: wild, Server: "null", MCPTool: "null", Approve: approve}
	}
	want := []ruleView{
		entry("git status", "git", "false", "true"),
		entry("npm *", "npm", "true", "true"),
		entry("rm", "rm", "false", "false"),
		entry("/^curl .*/", "/^curl", "true", "true"),
		entry("make", "make", "false", "false"),
		entry("bash", "bash", "false", "unknown"),
		entry("sh", "sh", "false", "unknown"),
		entry("node", "node", "false", "unknown"),
	}
	got := make([]ruleView, 0, len(nodes))
	for _, n := range nodes {
		got = append(got, viewRule(t, n))
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("\ngot  %+v\nwant %+v", got, want)
	}
	n := permissionRules(t, "vscode", model.ScopeProject, ".vscode/settings.json", `{"chat.tools.terminal.autoApprove": true}`)
	if len(n) != 1 {
		t.Fatalf("a non-object auto-approve value: got %d nodes, want 1", len(n))
	}
	if v := viewRule(t, n[0]); v.Tool != "unknown" || v.Approve != "unknown" || v.List != q("auto_approve") {
		t.Errorf("a non-object auto-approve value: got %+v, want list auto_approve, tool and approve Unknown", v)
	}
	if n := permissionRules(t, "vscode", model.ScopeProject, ".vscode/settings.json", `{"chat.tools.terminal.autoApprove": {}}`); len(n) != 0 {
		t.Errorf("an empty auto-approve map: got %d nodes, want 0", len(n))
	}
}

// TestPermissionRuleApproveOnlyVSCode: the approve field belongs to VS Code
// auto-approve nodes only; permissions-list nodes do not carry it.
func TestPermissionRuleApproveOnlyVSCode(t *testing.T) {
	for _, n := range permissionRules(t, "claude-code", model.ScopeProject, ".claude/settings.json", `{"permissions": {"allow": ["Bash(ls)", 42]}}`) {
		if v := viewRule(t, n); v.Approve != "" {
			t.Errorf("claude-code node has approve %s", v.Approve)
		}
	}
}

// TestPermissionRuleSecretRaw: a raw entry that pkg/secrets flags keeps its
// probe and its derived fields carry no text of it.
func TestPermissionRuleSecretRaw(t *testing.T) {
	nodes := permissionRules(t, "claude-code", model.ScopeProject, ".claude/settings.json",
		`{"permissions": {"allow": ["Bash(curl -H 'Authorization: token `+syntheticSecret+`' *)"]}}`)
	if len(nodes) != 1 {
		t.Fatalf("got %d nodes, want 1", len(nodes))
	}
	root, err := nodes[0].Root().MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if b := string(root); strings.Contains(b, syntheticSecret) || strings.Contains(b, syntheticSecret[:12]) {
		t.Errorf("secret text in node: %s", b)
	}
	if raw := nodes[0].Fields[1]; raw.Key != "raw" {
		t.Fatalf("second field %q, want raw", raw.Key)
	} else if _, ok := raw.Value.Secret(); !ok {
		t.Errorf("raw is not a secret probe: %v", raw.Value)
	}
	if got := viewRule(t, nodes[0]).Tool; got != "unknown" {
		t.Errorf("tool of a redacted entry %s, want unknown", got)
	}
}
