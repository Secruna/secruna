// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/mcpid"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/policies"
)

func claudeFixture(t *testing.T, template string) (*policy.Compiled, ClaudeOptions) {
	t.Helper()
	return claudeLayered(t, template, "")
}

// claudeLayered compiles the template at the user layer and, if system is not empty, that
// policy text at the system layer, so native locks and the registry come from policy keys.
func claudeLayered(t *testing.T, template, system string) (*policy.Compiled, ClaudeOptions) {
	t.Helper()
	data, err := policies.Files.ReadFile(template + ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := policy.Parse(data, policy.Options{File: template, Layer: policy.LayerUser})
	if err != nil {
		t.Fatal(err)
	}
	doc.Mode = policy.ModeEnforce
	sources, digests := []policy.Source{{Doc: doc}}, map[string]string{template: policy.Digest(data)}
	if system != "" {
		sys, err := policy.Parse([]byte(system), policy.Options{File: "system", Layer: policy.LayerSystem})
		if err != nil {
			t.Fatal(err)
		}
		sources, digests["system"] = append(sources, policy.Source{Doc: sys}), policy.Digest([]byte(system))
	}
	merged := policy.Merge(sources, policy.MergeOptions{})
	for _, d := range merged.Diagnostics {
		// The template's weaker values are reported against the template; the system keys must hold.
		if d.File == "system" {
			t.Fatal("system policy key ignored:", d)
		}
	}
	c, err := policy.Compile(merged, policy.CompileOptions{Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Downgrades: policy.BuiltinDowngrades, Digests: digests})
	if err != nil {
		t.Fatal(err)
	}
	o := ClaudeOptions{OS: "darwin", Scope: "user", UserHome: "/Volumes/Work/Dev", StateHome: "/Volumes/Work/Dev", BinaryPath: "/opt/homebrew/bin/secruna", ProjectRoot: "/Volumes/Work/Repo"}
	if err := json.Unmarshal(readClaude(t, "scopes.json"), &o.BuiltinScopes); err != nil {
		t.Fatal(err)
	}
	return c, o
}

func readClaude(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata/claude-code", name))
	if err != nil {
		t.Fatal(err)
	}
	if name != "scopes.json" {
		checkClaudeGoldenSource(t, name, b)
	}
	return b
}

func TestClaudeGolden(t *testing.T) {
	for _, tc := range []struct{ scope, mode, before, after string }{
		{"user", "enforce", "user/settings.before.json", "user/settings.after-enforce.json"},
		{"user", "observe", "user/settings.before.json", "user/settings.after-observe.json"},
		{"project", "enforce", "", "project/settings.local.json"},
		{"system", "enforce", "", "system/managed-settings.d/50-secruna.json"},
	} {
		t.Run(tc.scope+"-"+tc.mode, func(t *testing.T) {
			system := ""
			servers := []ClaudeMCPServer{{Name: "acme", Entry: mcpid.Entry{Command: "npx", Args: []string{"-y", "@modelcontextprotocol/server-github@2026.11.1"}}}, {Name: "docs-search", Entry: mcpid.Entry{URL: "https://docs-search.acme.example/mcp"}}, {Name: "messaging", Entry: mcpid.Entry{URL: "https://mcp.slack.com/*"}}}
			if tc.scope == "system" {
				// The B.5.2 policy as text: native locks and a pinned registry with unlisted blocked.
				system = "version: 1\nname: system\nmode: enforce\nnative: {lock_bypass_modes: true, managed_hooks_only: true}\nmcp:\n  unlisted: blocked\n  servers:\n"
				for i, s := range servers {
					id, err := mcpid.LaunchID(s.Entry, s.Context)
					if err != nil {
						t.Fatal(err)
					}
					d := policy.DecisionAuto
					if i == 2 {
						d = policy.DecisionBlocked
					}
					system += fmt.Sprintf("    %s: {identity: %q, default: %s}\n", s.Name, id.ID, d)
				}
			}
			c, o := claudeLayered(t, "baseline", system)
			c.PolicyMode = policy.Mode(tc.mode)
			o.Scope = tc.scope
			if tc.scope == "system" {
				o.StateHome = "/var/db/secruna"
				o.Servers = servers
			}
			plan, err := ClaudeCode(c, o)
			if err != nil {
				t.Fatal(err)
			}
			before := []byte("{}")
			if tc.before != "" {
				before = readClaude(t, tc.before)
			}
			got := renderClaude(t, before, plan)
			want := readClaude(t, tc.after)
			if !bytes.Equal(got, want) {
				t.Fatalf("golden mismatch\ngot:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

// The merger is a test harness only; production merge and transactions are in internal/guard/apply.
type (
	orderedMember struct {
		key   string
		value any
	}
	orderedObject []orderedMember
)

func (o orderedObject) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, m := range o {
		if i > 0 {
			b.WriteByte(',')
		}
		k, _ := json.Marshal(m.key)
		v, err := json.Marshal(m.value)
		if err != nil {
			return nil, err
		}
		b.Write(k)
		b.WriteByte(':')
		b.Write(v)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

func orderedRead(t *testing.T, d *json.Decoder) any {
	t.Helper()
	tok, err := d.Token()
	if err != nil {
		t.Fatal(err)
	}
	switch tok {
	case json.Delim('{'):
		o := orderedObject{}
		for d.More() {
			k, e := d.Token()
			if e != nil {
				t.Fatal(e)
			}
			o = append(o, orderedMember{k.(string), orderedRead(t, d)})
		}
		if _, e := d.Token(); e != nil {
			t.Fatal(e)
		}
		return o
	case json.Delim('['):
		a := []any{}
		for d.More() {
			a = append(a, orderedRead(t, d))
		}
		if _, e := d.Token(); e != nil {
			t.Fatal(e)
		}
		return a
	}
	return tok
}

func orderedPut(o orderedObject, path []string, v any, appendArray bool) orderedObject {
	i := 0
	for i < len(o) && o[i].key != path[0] {
		i++
	}
	if i == len(o) {
		o = append(o, orderedMember{key: path[0]})
	}
	if len(path) > 1 {
		child, _ := o[i].value.(orderedObject)
		o[i].value = orderedPut(child, path[1:], v, appendArray)
	} else if appendArray {
		old, _ := o[i].value.([]any)
		o[i].value = append(old, v.([]any)...)
	} else {
		o[i].value = v
	}
	return o
}

func renderClaude(t *testing.T, before []byte, p ClaudePlan) []byte {
	t.Helper()
	o := orderedRead(t, json.NewDecoder(bytes.NewReader(before))).(orderedObject)
	for _, e := range p.Elements {
		v := orderedRead(t, json.NewDecoder(bytes.NewReader(e.Value)))
		o = orderedPut(o, e.Path, v, e.Append)
	}
	b, err := json.MarshalIndent(o, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

func TestClaudePathsAndHome(t *testing.T) {
	for _, osName := range []string{"darwin", "linux", "windows"} {
		for _, scope := range []string{"user", "project", "system"} {
			t.Run(osName+"/"+scope, func(t *testing.T) {
				c, o := claudeFixture(t, "baseline")
				o.OS = osName
				o.Scope = scope
				home, repo, bin, state := "/Volumes/Work/Dev", "/Volumes/Work/Repo", "/opt/homebrew/bin/secruna", "/Volumes/Work/Dev"
				if osName == "windows" {
					home = `C:\Users\Alice`
					repo = `C:\Work\Repo`
					bin = `C:\Tools\secruna.exe`
					state = home
				}
				o.UserHome, o.ProjectRoot, o.BinaryPath, o.StateHome = home, repo, bin, state
				if scope == "system" {
					o.StateHome = map[string]string{"darwin": "/var/db/secruna", "linux": "/var/lib/secruna", "windows": `C:\ProgramData\Secruna`}[osName]
				}
				p, err := ClaudeCode(c, o)
				if err != nil {
					t.Fatal(err)
				}
				sep := "/"
				if osName == "windows" {
					sep = `\`
				}
				want := home + sep + ".claude" + sep + "settings.json"
				strategy := "merge_json"
				if scope == "project" {
					want = repo + sep + ".claude" + sep + "settings.local.json"
				}
				if scope == "system" {
					want = map[string]string{"darwin": "/Library/Application Support/ClaudeCode/managed-settings.d/50-secruna.json", "linux": "/etc/claude-code/managed-settings.d/50-secruna.json", "windows": `C:\Program Files\ClaudeCode\managed-settings.d\50-secruna.json`}[osName]
					strategy = "owned_file"
				}
				if p.Path != want || p.Strategy != strategy {
					t.Fatalf("path/strategy: %s %s", p.Path, p.Strategy)
				}
				for _, e := range p.Elements {
					if e.Path[0] != "hooks" {
						continue
					}
					var groups []struct {
						Hooks []struct {
							Command   string
							Args      []string
							Timeout   int
							OnFailure string
						}
					}
					if err := json.Unmarshal(e.Value, &groups); err != nil {
						t.Fatal(err)
					}
					h := groups[0].Hooks[0]
					wantArgs := []string{"guard", "hook", "--client", "claude-code", "--event", e.Path[1], "--home", o.StateHome}
					if h.Command != bin || !reflect.DeepEqual(h.Args, wantArgs) {
						t.Fatal("nonliteral registration", h)
					}
					timeout := 10
					failure := ""
					if e.Path[1] == "PreToolUse" {
						timeout = 120
						failure = "block"
					}
					if h.Timeout != timeout || h.OnFailure != failure {
						t.Fatal("hook timing/failure", h)
					}
				}
			})
		}
	}
	c, o := claudeFixture(t, "baseline")
	o.ConfigDir = "/Volumes/Work/Alternate"
	p, err := ClaudeCode(c, o)
	if err != nil || p.Path != "/Volumes/Work/Alternate/settings.json" {
		t.Fatal(p, err)
	}
	for _, bad := range []string{"", "~", "relative", "/tmp/${HOME}", "/tmp/%USERPROFILE%"} {
		for _, field := range []string{"binary", "home"} {
			t.Run(fmt.Sprint(field, bad), func(t *testing.T) {
				c, o := claudeFixture(t, "baseline")
				if field == "binary" {
					o.BinaryPath = bad
				} else {
					o.StateHome = bad
				}
				if _, err := ClaudeCode(c, o); err == nil {
					t.Fatal("accepted unresolved path")
				}
			})
		}
	}
}

func TestClaudeInvalidInputs(t *testing.T) {
	_, o := claudeFixture(t, "baseline")
	if _, err := ClaudeCode(nil, o); err == nil {
		t.Fatal("nil policy")
	}
	for _, change := range []func(*policy.Compiled, *ClaudeOptions){func(c *policy.Compiled, _ *ClaudeOptions) { c.PolicyMode = "unknown" }, func(_ *policy.Compiled, o *ClaudeOptions) { o.Scope = "unknown" }, func(_ *policy.Compiled, o *ClaudeOptions) { o.OS = "unknown" }, func(_ *policy.Compiled, o *ClaudeOptions) { o.BuiltinScopes = nil }} {
		c, o := claudeFixture(t, "baseline")
		change(c, &o)
		if _, err := ClaudeCode(c, o); err == nil {
			t.Fatal("unknown input accepted")
		}
	}
}

func hasClaude(p ClaudePlan, key string) bool {
	for _, e := range p.Elements {
		if strings.Join(e.Path, ".") == key {
			return true
		}
	}
	return false
}

func TestClaudeVersionFloor(t *testing.T) {
	for _, tc := range []struct {
		input, want string
		bad         bool
	}{{"", "2.1.295", false}, {"2.1.1", "2.1.295", false}, {"2.1.999", "2.1.999", false}, {"3.0.0", "3.0.0", false}, {"2.10.0", "2.10.0", false}, {"unknown", "", true}, {"2.+1.300", "", true}, {"02.1.300", "", true}, {"+3.0.0", "", true}, {"2.1.0300", "", true}, {"2.1.-0", "", true}, {"2.1.", "", true}, {"2.1.99999999999999999999", "", true}} {
		c, o := claudeFixture(t, "baseline")
		o.Scope = "system"
		o.StateHome = "/var/db/secruna"
		o.MinimumVersion = tc.input
		p, err := ClaudeCode(c, o)
		if tc.bad {
			if err == nil {
				t.Fatal("invalid version accepted")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, e := range p.Elements {
			if e.Path[0] == "requiredMinimumVersion" {
				got = append(got, string(e.Value))
			}
		}
		if diff := cmp.Diff([]string{fmt.Sprintf("%q", tc.want)}, got); diff != "" {
			t.Fatal("managed floor (-want +got):", diff)
		}
	}
}
