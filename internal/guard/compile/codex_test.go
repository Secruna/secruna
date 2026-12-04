// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/pelletier/go-toml/v2"

	"github.com/secruna/secruna/internal/guard/apply"
	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/pkg/mcpid"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/policies"
)

// docHash is the policy hash the documentation examples print. The test sets it on
// the compiled fixture: the examples were not generated from this engine.
const docHash = "sha256:549f8def59b521b9e6fc26f4df34ad79003dfa75051c65e5c9fb998737c3ae81"

func codexFixture(t *testing.T) (*policy.Compiled, compile.CodexOptions) {
	t.Helper()
	data, err := policies.Files.ReadFile("baseline.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := policy.Parse(data, policy.Options{File: "baseline", Layer: policy.LayerUser})
	if err != nil {
		t.Fatal(err)
	}
	doc.Mode = policy.ModeEnforce
	c, err := policy.Compile(policy.Merge([]policy.Source{{Doc: doc}}, policy.MergeOptions{}), policy.CompileOptions{Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Digests: map[string]string{"baseline": policy.Digest(data)}})
	if err != nil {
		t.Fatal(err)
	}
	c.PolicyHash = docHash
	return c, compile.CodexOptions{OS: "darwin", Scope: "user", UserHome: "/Volumes/Work/Dev", StateHome: "/Volumes/Work/Dev", BinaryPath: "/opt/homebrew/bin/secruna", ProjectRoot: "/Volumes/Work/Repo", ProjectTrust: "trusted"}
}

// codexLocks configures the B.5.5 example: both locks and an MCP registry with
// unlisted: blocked, at system scope.
func codexLocks(t *testing.T, c *policy.Compiled, o *compile.CodexOptions) {
	t.Helper()
	o.Scope, o.StateHome = "system", "/var/db/secruna"
	c.Native.LockBypassModes = true
	c.Native.ManagedHooksOnly = true
	c.Defaults[len(c.Defaults)-1]["mcp.unlisted"] = policy.DecisionBlocked
	c.UnattendedDefaults[len(c.UnattendedDefaults)-1]["mcp.unlisted"] = policy.DecisionBlocked
	o.Servers = []compile.ClaudeMCPServer{{Name: "github", Entry: mcpid.Entry{Command: "npx", Args: []string{"-y", "@modelcontextprotocol/server-github@2026.11.1"}}}, {Name: "docs-search", Entry: mcpid.Entry{URL: "https://docs-search.acme.example/mcp"}}, {Name: "messaging", Entry: mcpid.Entry{URL: "https://mcp.example.com/*"}}}
	reg := map[string]policy.CompiledServer{}
	for i, s := range o.Servers {
		id, err := mcpid.LaunchID(s.Entry, s.Context)
		if err != nil {
			t.Fatal(err)
		}
		d := policy.DecisionAuto
		if i == 2 {
			d = policy.DecisionBlocked
		}
		reg[s.Name] = policy.CompiledServer{Identity: id.ID, Values: map[string]policy.CompiledEntry{"default": {Then: policy.CompiledThen{Decision: d}}}}
	}
	c.MCP[len(c.MCP)-1] = reg
}

// readCodex reads a fixture and checks that it equals the documentation example,
// except for the one correction B.1 principle 2 names: "~ in the examples" is
// the absolute state directory of the fixture.
func readCodex(t *testing.T, name string) []byte {
	t.Helper()
	fixture, err := os.ReadFile(filepath.Join("testdata/codex", name))
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile(filepath.Join("../../../docs/examples/compile/codex", name))
	if err != nil {
		t.Fatal(err)
	}
	if name == "user/hooks.json" || name == "project/hooks.json" {
		source = bytes.ReplaceAll(source, []byte(` --home ~"`), []byte(` --home /Volumes/Work/Dev"`))
	}
	if diff := cmp.Diff(string(source), string(fixture)); diff != "" {
		t.Fatalf("documentation example differs beyond the home correction (-source +fixture):\n%s", diff)
	}
	return fixture
}

func file(t *testing.T, p compile.CodexPlan, strategy string) compile.CodexFile {
	t.Helper()
	var found []compile.CodexFile
	for _, f := range p.Files {
		if f.Strategy == strategy {
			found = append(found, f)
		}
	}
	if len(found) != 1 {
		t.Fatalf("want one %s file, got %d", strategy, len(found))
	}
	return found[0]
}

func renderHooks(t *testing.T, f compile.CodexFile) []byte {
	t.Helper()
	elems := make([]apply.Element, 0, len(f.JSON))
	for _, e := range f.JSON {
		elems = append(elems, apply.Element(e))
	}
	m, err := apply.MergeJSON(context.Background(), "hooks.json", []byte("{}"), elems, nil)
	if err != nil {
		t.Fatal(err)
	}
	return append(m.Data, '\n')
}

func strictTOML(t *testing.T, data []byte) {
	t.Helper()
	var v map[string]any
	d := toml.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&v); err != nil {
		t.Fatalf("not strict TOML: %v", err)
	}
}

func equal(t *testing.T, got, want []byte) {
	t.Helper()
	if diff := cmp.Diff(string(want), string(got)); diff != "" {
		t.Fatalf("golden mismatch (-want +got):\n%s", diff)
	}
}

func TestCodexGolden(t *testing.T) {
	for _, scope := range []string{"user", "project"} {
		t.Run(scope, func(t *testing.T) {
			c, o := codexFixture(t)
			o.Scope = scope
			p, err := compile.Codex(c, o)
			if err != nil {
				t.Fatal(err)
			}
			root := map[string]string{"user": "/Volumes/Work/Dev/.codex/", "project": "/Volumes/Work/Repo/.codex/"}[scope]
			hooks, rules := file(t, p, "merge_json"), file(t, p, "owned_file")
			if hooks.Path != root+"hooks.json" || rules.Path != root+"rules/secruna.rules" || len(p.Files) != 2 {
				t.Fatalf("paths: %+v", p.Files)
			}
			equal(t, renderHooks(t, hooks), readCodex(t, scope+"/hooks.json"))
			equal(t, rules.Data, readCodex(t, scope+"/rules/secruna.rules"))
		})
	}
	for _, tc := range []struct {
		name, before, after string
		locks               bool
	}{
		{"system-baseline", "", "system/requirements.fresh-baseline.toml", false},
		{"system-locks", "system/requirements.before.toml", "system/requirements.after-enforce.toml", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, o := codexFixture(t)
			o.Scope, o.StateHome = "system", "/var/db/secruna"
			if tc.locks {
				codexLocks(t, c, &o)
			}
			p, err := compile.Codex(c, o)
			if err != nil {
				t.Fatal(err)
			}
			hooks, req := file(t, p, "merge_json"), file(t, p, "merge_toml")
			if hooks.Path != "/etc/codex/hooks.json" || req.Path != "/etc/codex/requirements.toml" || len(p.Files) != 2 {
				t.Fatalf("paths: %+v", p.Files)
			}
			equal(t, renderHooks(t, hooks), readCodex(t, "system/hooks.json"))
			before := []byte{}
			if tc.before != "" {
				before = readCodex(t, tc.before)
				strictTOML(t, before)
			}
			m, err := apply.MergeTOML(context.Background(), "requirements.toml", before, req.TOML)
			if err != nil {
				t.Fatal(err)
			}
			if len(m.Conflicts) != 0 {
				t.Fatalf("conflicts: %v", m.Conflicts)
			}
			want := readCodex(t, tc.after)
			strictTOML(t, want)
			strictTOML(t, m.Data)
			equal(t, m.Data, want)
		})
	}
}

func TestCodexNotes(t *testing.T) {
	has := func(p compile.CodexPlan, text string) bool {
		for _, n := range p.Notes {
			if n.Client == "codex" && strings.Contains(n.Note, text) {
				return true
			}
		}
		return false
	}
	for _, trust := range []string{"", "untrusted", "TRUSTED", "trusted"} {
		c, o := codexFixture(t)
		o.Scope, o.ProjectTrust = "project", trust
		p, err := compile.Codex(c, o)
		if err != nil {
			t.Fatal(err)
		}
		if has(p, "not trusted") != (trust != "trusted") {
			t.Errorf("trust %q: notes %v", trust, p.Notes)
		}
	}
	c, o := codexFixture(t)
	codexLocks(t, c, &o)
	p, err := compile.Codex(c, o)
	if err != nil {
		t.Fatal(err)
	}
	if !has(p, "not verified on this client version") {
		t.Errorf("bypass lock not marked unverified: %v", p.Notes)
	}
	for _, f := range p.Files {
		if bytes.Contains(f.Data, []byte(`"prompt"`)) || strings.Contains(strings.ToLower(f.Path), "prompt") {
			t.Error("prompt rule generated")
		}
	}
}

func TestCodexBypassLockExistingProfiles(t *testing.T) {
	c, o := codexFixture(t)
	codexLocks(t, c, &o)
	p, err := compile.Codex(c, o)
	if err != nil {
		t.Fatal(err)
	}
	before := []byte("[allowed_permission_profiles]\n\":danger-full-access\" = true\n")
	m, err := apply.MergeTOML(context.Background(), "requirements.toml", before, file(t, p, "merge_toml").TOML)
	if err != nil {
		t.Fatal(err)
	}
	want := []apply.TOMLConflict{{Key: "allowed_permission_profiles", Value: "[allowed_permission_profiles]\n\":read-only\" = true\n\":workspace\" = true\n"}}
	if diff := cmp.Diff(want, m.Conflicts); diff != "" {
		t.Fatalf("bypass lock conflicts (-want +got):\n%s", diff)
	}
	strictTOML(t, m.Data)
	var merged map[string]any
	if err := toml.Unmarshal(m.Data, &merged); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(map[string]any{":danger-full-access": true}, merged["allowed_permission_profiles"]); diff != "" {
		t.Fatalf("conflicting allow-list changed (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]any{"read-only", "workspace-write"}, merged["allowed_sandbox_modes"]); diff != "" {
		t.Fatalf("legacy lock missing (-want +got):\n%s", diff)
	}
}

func TestCodexObserveWritesHooksOnly(t *testing.T) {
	for _, scope := range []string{"user", "project", "system"} {
		c, o := codexFixture(t)
		c.PolicyMode = policy.ModeObserve
		o.Scope = scope
		if scope == "system" {
			codexLocks(t, c, &o)
		}
		p, err := compile.Codex(c, o)
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Files) != 1 || p.Files[0].Strategy != "merge_json" {
			t.Errorf("%s: observe wrote native settings: %+v", scope, p.Files)
		}
	}
}

func TestCodexShellPrefixRule(t *testing.T) {
	c, o := codexFixture(t)
	layer := &c.Layers[len(c.Layers)-1]
	layer.Rules = append(layer.Rules,
		policy.CompiledRule{ID: "user/no-merge", When: json.RawMessage(`{"kind":["shell"],"program":["gh"],"subcommand":["pr merge"]}`), Then: policy.CompiledThen{Decision: policy.DecisionBlocked}, Mode: policy.ModeEnforce, Reason: "Merges go through review."},
		policy.CompiledRule{ID: "user/no-curl-ask", When: json.RawMessage(`{"kind":["shell"],"program":["curl"]}`), Then: policy.CompiledThen{Decision: policy.DecisionAsk}, Mode: policy.ModeEnforce},
		policy.CompiledRule{ID: "user/odd", When: json.RawMessage(`{"kind":["shell"],"program":["a\"b"]}`), Then: policy.CompiledThen{Decision: policy.DecisionBlocked}, Mode: policy.ModeEnforce},
	)
	p, err := compile.Codex(c, o)
	if err != nil {
		t.Fatal(err)
	}
	rules := string(file(t, p, "owned_file").Data)
	want := "prefix_rule(\n    pattern = [\"gh\", \"pr\", \"merge\"],\n    decision = \"forbidden\",\n    justification = \"Secruna Guard: blocked by rule user/no-merge. Merges go through review.\",\n)\n# <<< secruna <<<\n"
	if !strings.HasSuffix(rules, want) {
		t.Fatalf("N10 rule missing:\n%s", rules)
	}
	if strings.Contains(rules, "curl") || strings.Contains(rules, `a\"b`) || strings.Contains(rules, "prompt") {
		t.Fatalf("ask or unrepresentable rule compiled:\n%s", rules)
	}
	o.Scope, o.StateHome = "system", "/var/db/secruna"
	p, err = compile.Codex(c, o)
	if err != nil {
		t.Fatal(err)
	}
	m, err := apply.MergeTOML(context.Background(), "requirements.toml", nil, file(t, p, "merge_toml").TOML)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(m.Data, []byte(`{ pattern = [{ token = "gh" }, { token = "pr" }, { token = "merge" }], decision = "forbidden"`)) {
		t.Fatalf("N10 rule missing in requirements:\n%s", m.Data)
	}
}

func TestCodexCommandQuoting(t *testing.T) {
	c, o := codexFixture(t)
	o.BinaryPath, o.StateHome = "/Volumes/Work Disk/bin/secruna", "/Volumes/Work Disk/home"
	p, err := compile.Codex(c, o)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(renderHooks(t, file(t, p, "merge_json"))); !strings.Contains(got, `"command": "'/Volumes/Work Disk/bin/secruna' guard hook --client codex --event PreToolUse --home '/Volumes/Work Disk/home'"`) {
		t.Fatalf("path with a space not quoted:\n%s", got)
	}
}

func TestCodexInvalidInputs(t *testing.T) {
	_, o := codexFixture(t)
	if _, err := compile.Codex(nil, o); err == nil {
		t.Fatal("nil policy accepted")
	}
	for name, change := range map[string]func(*policy.Compiled, *compile.CodexOptions){
		"mode":            func(c *policy.Compiled, _ *compile.CodexOptions) { c.PolicyMode = "unknown" },
		"scope":           func(_ *policy.Compiled, o *compile.CodexOptions) { o.Scope = "unknown" },
		"os":              func(_ *policy.Compiled, o *compile.CodexOptions) { o.OS = "unknown" },
		"relative binary": func(_ *policy.Compiled, o *compile.CodexOptions) { o.BinaryPath = "secruna" },
		"tilde home":      func(_ *policy.Compiled, o *compile.CodexOptions) { o.StateHome = "~" },
		"quote in path":   func(_ *policy.Compiled, o *compile.CodexOptions) { o.BinaryPath = "/opt/it's/secruna" },
		"policy hash":     func(c *policy.Compiled, _ *compile.CodexOptions) { c.PolicyHash = "sha256:zz" },
		"system home":     func(_ *policy.Compiled, o *compile.CodexOptions) { o.Scope = "system" },
	} {
		t.Run(name, func(t *testing.T) {
			c, o := codexFixture(t)
			change(c, &o)
			if _, err := compile.Codex(c, o); err == nil {
				t.Fatal("invalid input accepted")
			}
		})
	}
}

func TestCodexPaths(t *testing.T) {
	for _, tc := range []struct{ os, scope, home, state, hooks, native string }{
		{"linux", "system", "/home/alice", "/var/lib/secruna", "/etc/codex/hooks.json", "/etc/codex/requirements.toml"},
		{"windows", "system", `C:\Users\Alice`, `C:\ProgramData\Secruna`, `C:\ProgramData\OpenAI\Codex\hooks.json`, `C:\ProgramData\OpenAI\Codex\requirements.toml`},
		{"windows", "user", `C:\Users\Alice`, `C:\Users\Alice`, `C:\Users\Alice\.codex\hooks.json`, `C:\Users\Alice\.codex\rules\secruna.rules`},
	} {
		c, o := codexFixture(t)
		o.OS, o.Scope, o.UserHome, o.StateHome = tc.os, tc.scope, tc.home, tc.state
		if tc.os == "windows" {
			o.BinaryPath = `C:\Tools\secruna.exe`
		}
		p, err := compile.Codex(c, o)
		if err != nil {
			t.Fatal(err)
		}
		if p.Files[0].Path != tc.hooks || p.Files[1].Path != tc.native {
			t.Errorf("%s/%s: %s %s", tc.os, tc.scope, p.Files[0].Path, p.Files[1].Path)
		}
	}
	c, o := codexFixture(t)
	o.CodexHome = "/Volumes/Work/CodexHome"
	if p, err := compile.Codex(c, o); err != nil || p.Files[0].Path != "/Volumes/Work/CodexHome/hooks.json" {
		t.Fatal(p.Files, err)
	}
}
